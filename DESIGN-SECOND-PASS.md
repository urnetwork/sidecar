# Design addendum: changes for the second pass

The owner, 2026-12-06: "this design change will be implemented after the current design lands. Can we mark design changes going forward in an addendum of changes to land in the second pass?"

Then, asked whether fixes the current build needs go here too: "yes all fixes in design should go into the second pass design".

This file holds every design change made from that date on, fixes included. **None of it governs the current build.** [DESIGN.md](DESIGN.md), [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md), [DESIGN-UI.md](DESIGN-UI.md), [INTEGRATION.md](INTEGRATION.md) and the files that amend them now, [DESIGN-AMENDMENTS.md](DESIGN-AMENDMENTS.md) and [DESIGN-COMPUTE-AMENDMENTS.md](DESIGN-COMPUTE-AMENDMENTS.md), govern until the current design lands. The second pass starts after that, and folds these entries into those documents, in order.

Until then, build to the current documents. A fix whose design flaw stops the current build is still an entry here: it is marked "blocks the current build" and goes to the owner ([HANDOFF.md](HANDOFF.md) section 11).

## How to read an entry

Each entry gives:

- the owner's words, verbatim, and its status: drafted, decided or folded;
- a short summary;
- the text it adds, written as it will stand once folded in ("To become DESIGN-COMPUTE.md §34");
- the changes to the current text, one numbered item per edit, quoting enough of the current words to find them, so that folding it in is mechanical;
- where it changes a position the owner took before, the earlier words and the change;
- its tests, in INTEGRATION.md section 10's format, with the gate "second pass";
- the research it rests on, filed in factury's research/papers.

IDs continue the current documents' series. CO-67 follows DESIGN-COMPUTE.md's CO-66, for example, so an entry folds in without renumbering. An entry that changes text an earlier entry also changes says so.

## Folding an entry in

When the second pass starts, a track takes one entry at a time, in order. In one commit, it:

1. applies the entry's changes to the current documents;
2. adds its tests to INTEGRATION.md section 10;
3. replaces the entry's body here with one line naming that commit.

## Entries

| # | Change | Owner's words | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [Parallel by default: no bottlenecks, no blockers](#1-parallel-by-default-no-bottlenecks-no-blockers-co-67) | CO-67, CO-68 | 2026-12-06 | DESIGN-COMPUTE.md: a new §34 and Appendix K, and 121 edits across §2, §6, §7, §15, §16, §18 to §25, §29 to §31, §33 and the registers; DESIGN-UI.md: 13 edits; INTEGRATION.md section 10: PAR-1 to PAR-17. It changes five earlier owner positions, each approved by the owner (CO-68) | decided |
| 2 | [ur.io/cli: "Zero waits"](#2-uriocli-zero-waits-ui-44) | UI-44 | 2026-12-06 | DESIGN-UI.md's owner statements and CLI page; the site mockup's CLI page; FOCUS-SITE-HANDOFF.md; INTEGRATION.md's SITE-7. It lands with entry 1, whose scheduler it names | decided |
| 3 | [Deadlines, the critical first pass, and every host's resources](#3-deadlines-the-critical-first-pass-and-every-hosts-resources-co-69-co-70) | CO-69, CO-70, CO-71 | 2026-12-06 | DESIGN-COMPUTE.md: a new §35, 104 edits across §1, §2, §6, §7, §15, §16, §18 to §20, §24, §29, §31, §33, §34 and the registers, and 10 to Appendix K; DESIGN-UI.md: 16 edits; INTEGRATION.md section 10: DUE-1 to DUE-30. It folds in after entry 1, and changes six earlier owner positions, each approved by the owner (CO-71) | decided |
| 4 | [No work left behind: open questions and unmerged work](#4-no-work-left-behind-open-questions-and-unmerged-work-co-72-ui-45) | CO-72, UI-45, CO-73 | 2026-12-07 | DESIGN-COMPUTE.md: a new §36, 69 edits across the front matter, §2, §7, §13, §15, §16, §18, §19, §24, §29, §31, §33 to §35 and the registers, and 6 to Appendix K; DESIGN-UI.md: 15 edits; INTEGRATION.md section 10: THR-1 to THR-17, with SITE-7's change for entries 2 and 5; its notes in research_notes/No work left behind/. It folds in after entries 1 and 3, and changes one earlier owner position, approved by the owner (CO-73) | decided |
| 5 | [ur.io/cli: "No work left behind"](#5-uriocli-no-work-left-behind-ui-46) | UI-46 | 2026-12-07 | DESIGN-UI.md's owner statements and CLI page; the site mockup's CLI page; FOCUS-SITE-HANDOFF.md; INTEGRATION.md's SITE-7. It lands with entry 4, whose tracking it names | decided |
| 6 | [Redaction and human-only input](#6-redaction-and-human-only-input-co-74-co-76) | CO-74, CO-76, CO-75 | 2026-12-07 | DESIGN-COMPUTE.md: a new §37, 64 edits across the front matter, §2, §7, §15, §18 to §21, §24, §31, §32, §36 and the registers, and 3 to Appendix K; DESIGN.md: 3 edits to §16.7 and §16.8; RECORD.md: 3 edits to its file hashes; DESIGN-UI.md: 6 edits; INTEGRATION.md section 10: SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10, with SITE-7's change for entry 7. It folds in after entry 4, changes no earlier owner position, and records the owner's decision of Q-CTXH-10 (CO-75) | decided |
| 7 | [ur.io/cli: "Secrets stay secret"](#7-uriocli-secrets-stay-secret-ui-47) | UI-47 | 2026-12-07 | DESIGN-UI.md's owner statements and CLI page; the site mockup's CLI page; FOCUS-SITE-HANDOFF.md; INTEGRATION.md's SITE-7. It lands with entry 6, whose human-only input and redaction it names | decided |

## 1. Parallel by default: no bottlenecks, no blockers (CO-67)

### The owner's words

> CO-67: "a general principle of our harness is that it should always aim to minimize dependencies and do as much work in parallel without waiting on or blocking other work. Are there ways we can bake that principle into the design?" then, while it was being looked into, "don't be a bottleneck and avoid bottlenecks" and "don't be a blocker and avoid blockers" (2026-12-06)

> CO-68: Asked CO-67's questions one at a time: Q-PAR-1 "Queue, as now"; then, while the next questions were being asked: "Can the user choose new session versus queeu in current session? It would be nice to have some kind of auto mode that just does the right thing. We don't want to create a ton a parallel sessions for work that should be sequential"; then, asked how Auto should decide, "Rules, same folder queues (Recommended)", whose option read: "Auto starts a new session only when the run can't collide with the busy one. It must be separate work (not a follow-up in the same thread or program), and either work in a different folder or only read (sent read-only). Everything else queues, and at most 2 extra sessions run per device. The card says which and why, with one tap to switch."; Q-PAR-2 "Ask and keep going (Recommended)"; the scheduled run (Q-PROG-2's change) "Park the action (Recommended)"; the plan's limit (Q-PLAN-5's change) "Only that plan's agents (Recommended)" (2026-12-06)

Drafted 2026-12-06; its owner questions decided the same day (CO-68); lands in the second pass, after the current design.

### Summary

The Harness gets one rule: a wait holds only the work that depends on it, and everything else goes on. Every wait goes through one helper that names its cause, has a deadline and a written default, and shows to the person; a new appendix lists them all (Appendix K: 96 rows, 37 of them new or changed here).
A call that needs the person is parked, not the agent: its result comes back as a message once they decide, checked again against what they approved. A question to the person is asked, and the agent goes on.
Calls are ordered by the files and targets they touch rather than by tool, reads start while the response is still streaming, and a slow call becomes a background job.
Children's answers reach their parent on their own; each writer child works on a branch of its own, and the merged result is checked; plans and programs run their independent steps at once.
A refusing provider gives way to another instance of the model, or a provider the person named, and an attended run hedges a slow first token once. Compaction, the reviewer, the checks, the record and the classifier work beside the agent.
What the model never sees is always on; what it sees is on by default, and the bench turns it off for a model it hurts. Approvals, taint, budgets and the record keep their rules: nothing outward runs before its approval.

### To become DESIGN-COMPUTE.md §34

Folded in, this is `## 34. Parallel by default: no bottlenecks, no blockers`, after §33 and before Appendix A, each `####` heading below becoming `###`.

#### 34.1 Purpose and scope

On 2026-12-06 the owner set a general principle for the Harness: that it "should always aim to minimize dependencies and do as much work in parallel without waiting on or blocking other work", and asked whether the design could bake it in. While that was being looked into, the owner added "don't be a bottleneck and avoid bottlenecks" and "don't be a blocker and avoid blockers" (CO-67). This section makes the principle the Harness's default, and holds the rest of the design to it through a register of every wait (Appendix K).

In short: every wait goes through one helper that names its cause, bounds it and runs a written default at its deadline, and Appendix K lists them all (34.5). A call that needs the person is parked, not the run; calls run at once unless they touch the same thing, a read starts before the response that asks for it has ended, and a slow call becomes a job (34.6). A question to the person is asked, and the agent goes on (34.7). Children fan out and their answers come to the parent on their own, each writer works on a branch of its own, and plans and programs run as graphs (34.8). A refusing model instance gives way to another, or to an alternate provider the person named, and an attended run hedges a slow first token once (34.9). Compaction, the reviewer, the checks, the record and the safety classifier work beside the agent, not in front of every step (34.10). The person never waits on the Harness, and a run for a busy attached session starts a session of its own or queues, as its sender or Auto picks (34.11). Every wait is seen and measured, and guided mode teaches working in parallel (34.12). A missing service fails only the calls that need it (34.13).

**Two kinds of mechanism.** Some of this the model never sees, and some it does:

- **Unseen by the model, always on:** keys and early start (34.6), compaction ahead, the record off the turn's path (34.10), failover (34.9), and the wait helper and its events (34.5). They change when things run, never what the model reads. Hedging is unseen too, and follows its own switch, `hedge` (34.9).
- **Seen by the model, on by default for every model, as the principle asks:** parked results (34.6), asking and going on (34.7), jobs past the foreground limit (34.6), and children's answers pushed to their parent (34.8). Each brings a result in later, as a message. Weaker models can do worse when results arrive out of turn (AsyncLM), so the bench measures each model with these on and off, paired, and turns them off for a model where they cost more than Q-AMP-1's 3-point margin (34.12). With them off, the agent waits as before, and the run's other agents still go on.

A result that comes later always arrives between turns, as a steer while the agent is mid-turn or as a follow-up that resumes it, and never into a response being generated, the easier case for a model.

It changes how the Harness waits and what goes on meanwhile, never what an agent may do: approvals, taint, budgets, profiles and the record keep their rules (D-HARN-28), and nothing outward runs before its approval. Attached harnesses run their own loops (§7.12), and the gateway serves calls as before (§8).

#### 34.2 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-PAR-1 | A wait holds only the work that depends on it; everything else goes on | CO-67: "without waiting on or blocking other work" |
| R-PAR-2 | Independent work runs at once: tool calls, agents, plan steps, checks, attempts, unless one needs another's result or they write the same thing | CO-67: "do as much work in parallel" |
| R-PAR-3 | Work is cut so its parts need little from each other: a child gets what it needs at launch, writers get their own workspace, a missing optional service fails only the calls that need it | CO-67: "minimize dependencies" |
| R-PAR-4 | No single lock, queue, agent, provider or person that every piece of work must pass through where another way exists; the parent agent, the reviewer, compaction and the recorder are never in front of every step | CO-67: "don't be a bottleneck and avoid bottlenecks" |
| R-PAR-5 | The Harness never blocks others: the person can always type, steer, stop, start another run or switch sessions; one agent's run never holds another's; a call holds a shared thing (a file, a session, a lock) no longer than it needs it | CO-67: "don't be a blocker and avoid blockers" |
| R-PAR-6 | Every wait is visible and bounded: it names what it waits on, emits a `wait` event, and has a deadline and a written default, or says why it has none | CO-67: "avoid blockers" |
| R-PAR-7 | Measured: the meter and the bench report wall time, time waiting by cause, and how much ran at once; the bench turns a setting of this section off for a model it hurts | CO-67; the bench decides (CO-58, §31.4) |
| R-PAR-8 | Every design change lists its waits in Appendix K in the same change, with what goes on meanwhile, the deadline and the default; a change that adds a run-wide or unbounded wait says why | CO-67: "bake that principle into the design" |

#### 34.3 What exists (2026-12-06)

| Fact | Citation |
|---|---|
| Pi's loop runs a batch's tool calls in parallel and persists them in order | §7.3 |
| Tools run "parallel by default; a tool marked sequential makes its batch sequential"; `tool_execution_start` in call order; a mutation queue orders file writes; a call starts only once the response that carries it has ended, and a response cut by length fails every call it carries | §7.4, §7.5's `Mode()`, §31.5 |
| Compaction runs in the run's path when the context passes its trigger: older results cleared first, a summary only if still over | §7.4, §31.6 |
| An O tool's call: "the agent waits on `approval_pending` until a person decides"; `compute_budget_raise` likewise; a web search's first disclosure and a personal-data match wait as on an approval; `connection_request` waits up to 10 minutes for an attached person. DESIGN's `Sidecar.Authorize` itself answers pending with the approval's id, and the caller makes the call again once it is approved, the daemon rebuilding and checking the action | §7.5, §7.8, §16.3, §21.6, §25.9; DESIGN §5.4, §16.6 |
| One tool already works the new way: `support_send` "answers at once" and every refusal "fails only its call": "Feedback never blocks work" | §28.14 |
| `ask_person` in an attended run "waits as on an approval"; a run no one attends takes each recommended choice at once ("Decided for you") | §33.5 |
| `agent_wait` blocks the parent until a child settles; 8 agents at once in a local Harness, 4 levels deep, a woken agent past them waiting its turn; a remote child given no thread reports to its parent in the parent's inbox | §7.9, §7.10, §20.7 |
| An inbox message is queued for the agent's next turn, or wakes an idle agent | §20.7 |
| `bash` stops a command at the `timeout_s` the model sets, 2 minutes by default; a meter after every turn; guided and lean modes, the bench deciding per model | §7.4, §7.5 (CO-56, CO-57), §31.4 |
| A run sent to a busy attached session queues, one at a time, at most 8 waiting (Q-HARN-18, owner: "The run queues and starts when the session finishes its current work."); a device away for a minute makes the run wait; a permission relay waits at most 75 s | §7.12 |
| On Community a run goes on while the store's holder is away, its writes queued and its reads from the device's cache; a turn waits only for the local journal | §7.7, R-HARN-13, IC-19 |
| The router moves a call to another instance of the same model that passes §5, up to 3 tries, never to another model, provider or label | §6.4, R-INFER-3, R-CCTX-2 |
| The reviewer is consulted when the agent is stuck and before it delivers, at most 5 times a run; outcome checks run before a run ends | §31.7, §31.10 |
| A scheduled run's action outside its standing approval pauses the run on `approval_pending`, up to 24 hours | §29.10 |
| An agent's plan (`work_plan`) is a list of steps with no dependencies between them; a program's manifest names agents and the edges between them, not steps | DESIGN-UI.md UI-27; §29.4 |

What is missing: one place every wait goes through; a way to wait for the person without stopping the agent; calls ordered by what they touch rather than by tool; slow calls that don't hold the turn; children's answers that come without asking; plans whose independent steps run at once; and a measure of how long work waited, and on what.

#### 34.4 What the research shows (2026-12-06)

Each figure below was checked against its source on 2026-12-06. The notes are in factury's research/papers, one per source, each with a row in its index. The Anthropic post was read on the web and is not filed there, since the index holds papers only.

- **Independent calls at once, each started as soon as its inputs are ready.** With gpt-3.5-turbo, the model's own parallel calls ran 1.61× and 2.76× faster than one call per turn at about the same accuracy; a dependency graph reached 1.80× and 3.74× at 3.37× to 6.73× less cost, and starting each call when its inputs resolved, before the plan was finished, added up to 1.3× (LLMCompiler, ICML 2024, arXiv 2312.04511, pp. 5, 6). Supports D-PAR-4, its early start, and D-PAR-13's "make independent calls in one response".
- **Order calls by what they read and write.** Serializing only calls whose declared read and write sets conflict, in the order the model emitted them, with undeclared tools treated as touching everything, made SWE-agent 1.40× faster on SWE-bench Lite with GPT-5.6 Sol at the same resolve rate (79.3% against 79.0%); a failed call cancelled only the calls that depended on it (AsyncFC, 2605.15077, pp. 5, 6, 9). Supports D-PAR-4's keys and its `bash` default (writes its workspace unless read-only), and D-PAR-7's "a failed step stops only the steps that need it".
- **In coding, the waits are long calls between turns, not batches.** In 212 Claude and Codex runs on SWE-Marathon, an average run spent 9,315 s inside tools, of which running a turn's calls together recovered 54 s; fewer than 10% of turns made two or more calls (TomasuLLM, 2609.38201, pp. 2, 3). Median calls took 2.1 s to 12 s, with an upper quartile of 58 s on SWE-Marathon, and a task spending a share f of its time in tools can gain at most 1/(1 − f) by hiding it (p. 9). Same-turn batching gave SWE-agent 1.04×, against 1.40× from not blocking on calls (AsyncFC, p. 9). Supports D-PAR-5 and a 30 s foreground limit that moves only the tail into jobs (Q-PAR-5); qualifies D-PAR-4, whose batches are the smaller win for coding; D-PAR-12's meter should show the share of time in tools, which bounds what any of this gains.
- **Ask, keep working, withdraw the question if the answer turns up.** In a model of agents sharing one person, an agent with other work "can be better off asking earlier", and letting it keep searching after asking and withdraw the question lowered the optimal cost in every setting examined (When Should AI Agents Ask?, 2610.41129, pp. 1, 10); the authors: "Interfaces should let agents keep working and searching after they ask, and should let them withdraw questions that they resolve themselves" (p. 20). New requests from a person delivered mid-run finished 2.4× faster than handled one after another (AsyncLM, 2412.07017, p. 10). Supports D-PAR-3, its withdrawal among it, and D-PAR-11.
- **A parked approval must stay bound to exactly what the person saw.** Released agent products ran a different operation under an existing approval once pending state changed; binding the approval to the complete operation and, at the moment of running, rebuilding it and asking again on any material change blocked this without breaking legitimate calls (Loopjacking, 2609.21081, pp. 1, 2, 13). Hence D-PAR-2's re-check: a parked call holds no key, so a later call may change its target; the re-check compares the call's effect with what was approved, not only policy, and the approval is used up when the call runs.
- **Fan out, and let results arrive on their own.** Kimi K2.5's trained orchestrator reached WideSearch targets 3× to 4.5× faster than one agent, with item-F1 79.0% against 72.7%, and BrowseComp 78.4% against 60.6%; each sub-agent returns one message when done (Kimi K2.5, 2602.02276, pp. 13 to 14, 28). Anthropic's research system cut research time by up to 90% on complex queries with 3 to 5 subagents in parallel, each running 3 or more tools at once, and named its synchronous wait a bottleneck: "the entire system can be blocked while waiting for a single subagent to finish searching" (Anthropic, "How we built our multi-agent research system", 2025-06-13, https://www.anthropic.com/engineering/multi-agent-research-system). Supports D-PAR-6.
- **Plans as graphs, timed by their critical path.** A web agent run as a dependency graph took 35% fewer steps (11.2 to 7.4) and about 65% less time with GPT-5-mini, at 3.00 tool calls a step against 0.83 (Flash-Searcher, ICLR 2026, 2509.25301, pp. 2, 9). Kimi counts time as "critical steps", the parent's steps plus the longest child's in each stage, so children that don't shorten the longest branch earn nothing (Kimi K2.5, p. 6). Supports D-PAR-7 and D-PAR-12's critical path in the bench.
- **Hedge late, not twice.** Sending a second copy only after the first has outlasted the 95th-percentile latency limits the extra load to about 5%; in Google's benchmark a hedge after 10 ms cut the 99.9th-percentile latency from 1,800 ms to 74 ms for 2% more requests (The Tail at Scale, CACM 56(2), 2013, p. 77). Supports D-PAR-8's failover on the p95 first-token time; qualifies Q-PAR-3: if the router keeps the first request running when it turns, at p95, to another instance of the model or a named alternate, that is this hedge, paying twice for about 5% of calls rather than all.
- **Compaction beside the run.** Compacting in the run's path took 26% to 44% of end-to-end time; preparing the summary while the agent went on, and keeping the steps it took meanwhile, cut latency 11.3% to 39.7% (Slipstream, 2605.08580, pp. 5, 8). Supports D-PAR-9.
- **Start early only what can't do harm.** Guessing and running a chess agent's next moves saved 19.5% of game time at 54.7% guess accuracy, but the authors allow only "idempotent, reversible, or sandboxed" effects and call naive speculation harmful for others (Speculative Actions, ICLR 2026, 2510.04371, pp. 2, 5, 7). Supports D-PAR-4's rule that only R calls start before the response ends.

**Cautions.**

- **Weaker models get worse when results arrive out of turn.** Prompted GPT-4o-mini fell from 55.08% to 41.44% and Llama-3B from 16.98% to 5.46% when call results came back asynchronously, while GPT-4o held (57.84% to 59.61%) (AsyncLM, p. 9). The bench's per-model settings, ask-and-wait and the foreground limit, are needed for such models (D-PAR-3, D-PAR-5, D-PAR-12).
- **Models don't fan out well on their own.** Kimi needed a reward against "serial collapse" (doing everything itself) and one against "spurious parallelism" (many sub-agents, no real split) (Kimi K2.5, p. 5); Anthropic's early agents spawned "50 subagents for simple queries" and duplicated one another's work (post). D-PAR-13's teaching and the bench's check that fan-out shortens the critical path matter.
- **Parallel writers break each other quietly.** Patches that passed alone failed together in 97% of runs on tasks built around real Django helpers, despite clean merges; a message describing the finished concurrent change recovered 82% (Passes Alone, Fails Together, 2609.25396, p. 4). On 834 runs of real merged pull-request pairs only one interfered (p. 4), so the risk is real but its rate unknown. Own worktrees (Q-PAR-4) don't prevent it: the parent checks the merged result, and a child tells running siblings when it changes something they use.
- **Parallelism costs tokens, and coding has less of it.** Multi-agent research used about 15× the tokens of chat, and "most coding tasks involve fewer truly parallelizable tasks than research" (Anthropic post). Flash-Searcher left out code tools because the overhead of concurrent code environments "would counteract the performance gains" (p. 15). Naive hedging "typically add[s] unacceptable additional load", and it helps only when slowness comes from interference rather than the request itself (The Tail at Scale, p. 77): a long prompt is slow everywhere, so the p95 must be measured per model and prompt size.
- **Overlap alone doesn't make a summary better.** Without its judge, Slipstream kept most of the latency gain but not the accuracy gain (p. 9); D-PAR-9 saves time, not quality.
- **Not our bench.** Most results are single runs on public benchmarks, several with older or smaller models than the catalog's; Kimi's is a vendor's report on a model trained to fan out, and Anthropic's a post about its own product. The bench measures each setting of §34 per model (R-PAR-7).

#### 34.5 Waits: one helper and a register

```go
// harness_wait.go; every leg but the VPN component's
type HarnessWait struct {
	Row      string    // its row in Appendix K: "K-12"
	Cause    string    // person | approval | job | agent | provider | store | session | device | key
	On       string    // what it waits on, in words, with its ids: "your approval to push to ur://acme/core"
	Holds    string    // call | agent | run | session: the least it can hold
	Deadline time.Time // zero only where its row says why there is none
	Default  string    // what happens at the deadline, in words, for the event and the run's card
}
// Wait holds only its caller, the call, agent or run it names; emits wait as it starts and ends (§7.6);
// counts its time to its cause on the meter (34.12); and at the deadline runs atDeadline, its row's default.
func (self *Harness) Wait(ctx context.Context, w *HarnessWait, ready <-chan struct{}, atDeadline func() error) error
```

| Cause | What waits on it |
|---|---|
| `person` | the person's own act that is no approval: a question (`ask_person`), a choice the Harness offers (the model-failure offer, an early stop's, a plan's limit), a confirmation, a disclosure, a connection's sign-in, Go after a plan |
| `approval` | an outward action's approval, the safety classifier's decision first, and a scheduled run's paused action |
| `job` | a job's end, for `job_wait`, a turn with nothing else, or a run's checks |
| `agent` | another agent: a child's end for `agent_wait`, a remote agent's answer, a launch queued past the run's backstop of 32 agents |
| `provider` | a model's first token or answer, a retry's backoff, the broker's `held` time, a search, a fetch, a connected service, a calendar, an enclave's provisioning, the local engine's queue |
| `store` | EVS: a read the device's cache can't answer while the store can't be reached, the local journal before a model call (IC-19) |
| `session` | an attached session: busy, idle until its next turn, or a prompt at its terminal |
| `device` | a device away: a session's device past a minute, an app in the background, a schedule's runner switched off, another device holding a token |
| `key` | a call behind another call of its batch that touches the same key (34.6) |

- **The least it holds.** A wait holds a call where it can, else the agent, else the run; a session or a device only where its row says so. Nothing in the Harness waits on the apps' UI thread or the person's input path (34.11).
- **Bounded** (R-PAR-6). A wait's deadline and default are its row's. A wait with none says why in its row: the agent can do nothing else, as when its own model needs the person's choice, and the rest of the run goes on; or the person asked for the stop, as `/plan` does; or the work it holds is no one's but a person's at their own pace, as a held version is.
- **Seen.** Every wait emits `wait` as it starts and as it ends (§7.6): its row, cause, what it waits on, what it holds, its deadline and default, and at its end how it ended, done, at its deadline or canceled, and how long it took.
- **One register.** Appendix K lists every wait in this design: what holds it, what goes on meanwhile, its deadline, what happens then, and its cause, each row with an id, `K-n`, that the code's `Row` names. A test reads the code's waits and the register and fails where they disagree, and a vet analyzer, as the support log has one (§18), flags a blocking receive, a sleep or a condition wait in the Harness's packages outside `Wait`, each allowed exception named with its reason (INTEGRATION.md's PAR-14).
- **Every change** (R-PAR-8). A design change lists the waits it adds or changes in Appendix K in the same change, with what goes on meanwhile, the deadline and the default; one that adds a wait holding a whole run, or one with no deadline, says why in its row.

#### 34.6 Calls: parked, keyed, started early, and jobs

**Parked, not waiting** (D-PAR-2). A call that needs the person no longer holds its agent:

```text
parks     a call that needs the person: an O tool's approval (§7.8, §16.3), compute_budget_raise, a
          confirmation (enclave_stop, harness_continue, or agent_stop of an agent the run didn't launch, from
          a tainted run), a disclosure a tool needs (web_search's first search, a child's model, a harness's
          runs), a personal-data match in a search (§21.6), a connection request (§25.5, §25.7)
answers   at once: {parked: <id>, waiting_on: <what, in words>}, with "This hasn't happened yet. Go on with
          work that doesn't need it; its result comes as a message."
keys      a parked call holds no key (below): later calls may touch the same file or target
decided   approved: the Harness rebuilds the call from its arguments, as DESIGN §16.6 has a caller make it
          again, and compares what it would do now with what the person approved; where a later call
          changed its target, so that its effect differs (another file's contents, another recipient,
          another branch head), it is not run, and goes back to the person as a new approval showing what
          changed (Loopjacking); otherwise Authorize checks that it is spendable, TS1's taint rule among the
          checks, the tool's before-hook checks the policy, the budget and the target's state at that
          moment, and the call runs, spending its approval
message   its result, a refusal from those checks, the denial or the new approval comes to the agent as a
          message between turns: a steer if the agent is mid-turn, else a follow-up that resumes the run,
          naming the call: "[sidecar] Your call 7 (git push to ur://acme/core main) was approved and ran: …"
waiting   the agent may end its turn saying what it waits on, and the message resumes it; the run shows
          Waiting only when every agent in it has nothing left but parked calls, questions and jobs (34.12)
expires   with its approval request's not_after (DESIGN §16.8), or after 24 hours where it has no request of
          its own (a confirmation, a disclosure, a connection request), the expiry arriving as a message and
          the call never run; a parked call outlives its run's end (Q-PAR-8): an approval then runs the call
          and resumes the run with its result
own model a disclosure the agent's own model needs holds that agent alone, which has nothing to run on;
          every other agent of the run goes on
never     nothing runs before its approval, as today; a parked call is evidence for no other approval; its
          result keeps the trust it would have had, a tainting result tainting the run
off       for a model the bench turned parked results off for (34.12), the agent waits on approval_pending
          as before, and the run's other agents go on
```

DESIGN's `Authorize` already answers pending with the approval's id and has the caller make the call again once it is approved (DESIGN §5.4, §16.6), so only the Harness's own waiting changes: it makes that call for the agent. MCP callers keep DESIGN's `approval_pending:<id>`. In a scheduled run a paused action is parked the same way, the run going on inside its scope (§29.10).

**Calls ordered by what they touch** (D-PAR-4). Each tool names, from a call's arguments, the keys the call touches and whether it writes each, and calls are serialized only where those conflict, in the order the model gave them (AsyncFC). This replaces §7.5's `Mode()` and "a tool marked sequential makes its batch sequential":

```text
file      file:<path>: read, ls, find, rg and grep over the workspace read; write and edit write
repo      repo:<root>: git status, log, diff, show and grep read; every other git command writes
evs       evs:<path>: evs_read, evs_list, search and rg over ur:// read; evs writes write
conn      conn:<id>, a connection or a calendar link: reads read; writes and sends write
enclave   enclave:<name>: enclave_list reads; create, stop, start and delete write
agent     agent:<id>: agent_prompt, agent_stop and agent_send to that agent write; agent_wait reads
screen    screen: a ui_request writes it, so a device's dialogs come one at a time
workspace workspace:<dir>, the command's directory on its host: bash, ssh_exec and enclave_exec read it when
          the command is on the read-only list, and write it otherwise
read-only ls, cat, head, tail, wc, stat, rg, grep, find without -delete or -exec, git status, git log, git diff
          and git show, alone or piped only into one another, with no redirection, no ; or && and no $(…)
writes    a command writes when it redirects output, pipes into a command that writes, or edits in place
          (cat a > b, … | tee x, sed -i): it writes the files it names where the Harness can tell, as file:
          keys, and its workspace otherwise; any other command not on the read-only list writes its workspace
none      a call to a remote service that changes nothing the run shares: web_search, web_fetch, models_list,
          compute_balance, listeners_list
unknown   a tool that names no keys, such as one a skill brings, writes every key
nest      keys nest: a write to workspace:<dir> conflicts with any file: or repo: key under that directory,
          and a write to repo:<root> with any file: key under its root; a write to a file: key conflicts with
          a read or write of a workspace: or repo: that contains it
order     a batch runs at once, except calls whose keys conflict, the same key or nested ones where at least
          one writes, which run in call order; tool_execution_start stays in call order, and ends come as
          calls settle
queue     the mutation queue is one queue per key, so a write to a.txt never waits on a write to b.txt
```

**Early start** (D-PAR-4). An R call starts as soon as its arguments are complete in the stream (`tool_call_end`, §6.4), once IC-19 has journaled it and §31.5 has checked it, while every call before it in the response is an R call already started; each call starting as its inputs are ready is where the most time is saved (LLMCompiler). W and O calls, and the calls after the first of them, start when the response ends, as now: only what can do no harm starts early (Speculative Actions), so a call that changes something never runs from a response that may yet be cut, and `tool_execution_start` stays in call order. A response cut by length still fails every call it carries (§7.4): an early call's result is kept in the record and dropped from the model's context, which reads the failure.

**Slow calls become jobs** (D-PAR-5). In coding, most waiting is a few long calls, not batches of short ones (TomasuLLM), so a limit that moves only the tail into the background serves most:

```text
when      a call still running at its foreground limit becomes a job: the call answers at once, {job: <id>,
          so_far: <its output's head and tail>}, the work goes on, and its result comes as a message when it
          ends, between turns: a steer mid-turn and a follow-up otherwise; a turn may end with jobs running,
          and a job's end resumes the run
limit     30 s, unless the bench sets another for the model (§31.4, 34.12); the call's own time limit, bash's
          timeout_s (CO-56) or ssh_exec's, stays its hard stop
ahead     any call may start as one with background: true, an argument every tool takes; a W or O call
          becomes a job only once it has started, so its approval and keys hold as for any call
tools     job_read(id, from?, lines?): its output so far, or its result once it ended
          job_wait(ids, any|all, timeout): returns when one or all have ended, or at the timeout with those
          ended so far, for an agent with nothing else to do
          job_stop(id): ends it as its tool's own stop does, keeping its output so far
limits    8 jobs at once per agent; the next is queued, shown in the run and the agent's card, and starts as
          one ends; an enclave's shape may raise it (Q-PAR-6)
keys      a job keeps its call's keys until it ends, so a write behind it waits, a key wait the run shows
waits     job_wait, agent_wait and harness_run_wait wait up to their own timeouts and never become jobs
off       for a model the bench turned jobs off for (34.12), a call runs to its own time limit, as before
cost      charged and recorded as its call is: the record keeps the output so far as the call's result and
          the end as a message entry naming the call (§24.4); the meter counts its time (34.12)
```

#### 34.7 Asking and going on

`ask_person` in a run the person attends (D-PAR-3):

```text
asks      the call answers at once, {asked: <id>}, with "Go on with what the answer won't change; the answer
          comes as a message."
answer    a message between turns, "[sidecar] The person answered: <question>: <choice>", as a steer, or as
          a follow-up that resumes the run if its agent has ended its turn; the person's own words, trusted,
          as §33.5 has them
withdraw  ask_person(withdraw: <id>, why) withdraws a question the agent has since settled itself, from the
          repository, the record or a result; the card closes as "Withdrawn: <why>", and the record keeps
          the question and why it was withdrawn (When Should AI Agents Ask?)
nothing   with nothing else left, the agent ends its turn saying what it waits on; the run shows Waiting,
left      counted in Needs you, and the answer resumes it
alone     unchanged: a run no one attends takes each recommended choice at once (§33.5's alone row); an
          attended run's question past its program's question timeout does the same
cap       unchanged (§33.5); a withdrawn question still counts
wait      the bench may set a model to ask and wait, §33.5's behavior before CO-67, where its intent tasks
          show the model doing work the answer changes, or where results that come later hurt it (34.12;
          §33.12, Q-PAR-2)
```

The tool's description adds what the guided prompt says (34.12): go on with what the answer won't change, leave what it would, and withdraw the question if you settle it yourself.

#### 34.8 Agents, plans and programs

**Answers come on their own** (D-PAR-6). Sub-agents that return one message when they are done, while the parent goes on, are what made fan-out pay in the systems studied; a parent that waits on each child in turn is the bottleneck (Kimi K2.5; Anthropic's research system):

```text
answers   a child's final answer reaches its parent as a message, between turns, when the child ends: a steer
          if the parent is mid-turn, else a follow-up that wakes it; a reader's only as its checked values
          (§7.9); it taints the parent as agent_wait's result does, a reader's checked values excepted (§7.9,
          §31.13); it is the Harness's own delivery, not an inbox message, so it counts toward no wake limit
          (§20.7)
wait      agent_wait(agents, any|all, timeout?) stays, for a parent with nothing else to do: any returns at the
          first to end, all at the last, each with its answer, and the timeout, 10 minutes unless the call sets
          one, with those ended so far, the rest still arriving as messages
launch    agent_launch carries what the child needs, so it needn't come back to ask: its instructions; intent,
          the parent's intent fields (§33.6), which the child's own plan starts from; paths, the files, refs and
          repos it works on; answer_schema; workspace (below); and hedge (34.9)
siblings  children whose paths touch the same files or modules are told of each other at launch, by name, so
          they can coordinate with agent_send; a child that changes something a sibling uses tells it
direct    a child's questions, approvals, disclosures and connection requests go to the person, labeled with
          the child, never through its parent, as approvals already do (§7.8); children message one another
          with agent_send and agent_inbox (§20.7) without the parent relaying, within §20.7's wakes
limits    4 levels deep, as now, since depth guards against recursion; no fixed width: §7.9's 8 concurrent
          agents go, and the run's budget, which children draw on (§7.9), and the providers' limits bound how
          many run at once; a backstop of 32 agents at work a run guards against runaway launches: a launch
          past it waits through the wait helper, cause agent, shown queued in the agent tree like any other
          wait, and starts as one ends, never refused (Q-PAR-9)
spread    children's calls spread over each model's instances, and the alternates the person named, as any
          calls do (34.9); a parent may give its children different models
off       for a parent whose model the bench turned pushed answers off for (34.12), children's answers come
          only through agent_wait, as before
```

**Own workspaces** (Q-PAR-4). Two writers in one worktree interleave their edits and break each other's builds, so each gets its own. Own branches don't stop changes that merge cleanly from failing together, though: patches built to conflict that way passed alone and failed together in 97% of runs, while real merged pairs of pull requests interfered once in 834 (Passes Alone, Fails Together). So the merged result is checked:

```text
own       a child launched with a write tool, to work in a git repository its parent has cloned, works in a copy
          of the parent's worktree in its own workspace (§7.5), on its own branch, ur/<parent>/<child>, from
          the parent's HEAD with its unpushed commits, so nothing is pushed to start it; ur git has no worktree
          command (§13.5), so the Harness makes the copy, sparse where the parent's clone is, within the
          child's own workspace cap; in an enclave, the system git's worktree in the agents' container
back      when the child ends, the Harness pushes its branch to the repo in EVS, under the child's run's
          provenance, and the child's answer names it; the parent fetches and merges it (§13.5's three-way
          merge), a conflict showing as any merge's does, and a tainted child's branch tainting the parent's
          run as any fetch of a tainted push does (§13.6)
checked   when the parent merges a child's branch, the Harness runs the run's outcome checks (§31.7) on the
          merged tree, as a job whose result comes as a message, so a change that breaks another child's is
          found before the run ends, not only each branch alone; the run's end checks the whole again
shared    workspace: shared puts a writer child in its parent's workspace instead, its writes ordered with the
          parent's by keys (34.6)
readers   a child with no write tool reads its parent's workspace, and needs no copy
```

**Plans as graphs** (D-PAR-7). Run as a graph, the same work takes fewer steps and less time, and its time is set by its longest chain, which is what the bench counts (Flash-Searcher; Kimi K2.5):

```text
steps     each step of an agent's plan (DESIGN-UI.md's work_plan, UI-27; §33.6) may name after, the steps it
          needs, and makes, what it produces (files, refs, an answer); a step without after needs nothing
agent     a step may also carry agent, a launch: the child's instructions, model, tools and workspace (above);
          the Harness launches such a step as a child as soon as every step it needs is done, and the step
          is done when the child's answer arrives
own       a step without agent is the plan's own agent's; the guided reminder (34.12) names the steps whose
          needs are met, which the agent may take in one turn
fails     a step that fails, its child failing or its check failing (§31.7), stops only the steps that need
          it, and those after them; the rest go on, and the agent is told which stopped and why (AsyncFC)
shown     the plan view shows the lanes, the steps that run at once, and the critical path, the longest chain
          of steps that must run in order (DESIGN-UI.md T25, T26); the plan stays the agent's claim (UI-27)
```

**Programs.** A program keeps its plan's graph: its manifest's `Steps` (§29.4), written from the entry agent's last plan, so Run again fans out the same way, each step whose needs are met launching at once (§29.4, §29.8). `/plan` shows the graph on its card before Go (§33.11).

#### 34.9 Providers: no single one in front

The router already moves a call to another instance of the same model (§6.4). A move to another provider is another matter: the provider is part of a model's canonical name (CO-18), and R-INFER-3 forbids a silent move to another provider, as R-CCTX-2 forbids it for a model in a TEE. So (D-PAR-8):

```text
failover  always on: on a rate or capacity refusal the router moves the call at once to another instance of
          its model that passes §5, where one is listed, before the Harness's backoff (§7.4), up to 3 tries
          in all, as now (§6.4); where none is left, to an alternate the person named
hedge     with hedge: auto in a run a person attends, or hedge: on, when an instance has sent no first token
          within the model's p95 first-token time, the router sends one copy of the call to another instance or
          a named alternate
          and keeps both running; the first to answer is kept and the other canceled, each charged at the
          usage its provider reports (§9.6); at most one hedge a call; waiting for the p95 sends a second
          copy for only about 5% of calls (The Tail at Scale)
p95       the router measures it from the device's own recent calls, per model, provider and prompt-size band
          (input under 8K tokens, 8K to 32K, 32K to 128K, over 128K), since a long prompt is slow on every
          provider (The Tail at Scale); until a band has 50 calls the catalog's figures stand in, which the
          probe and the bench measure (§6.3, §31.4), and 30 s where the catalog has none
alone     with hedge: auto, a run no one attends sends no hedge: no one waits on it, so a slow call runs to
          its own limits
alternates  another provider's entry for the model only where the person named it as an alternate for that
          model in advance, in the picker, Settings or ur models set --alternate, written to their models key
          as only their own act writes it (§16.4), as §31.9's fallback is named; an alternate carries the same
          label, passes the floor, the provider list and the person's allow, has its disclosure acknowledged
          (§2.8), and leaves through the egress the person chose (CO-55)
shown     the badge on each message names the provider that answered (§7.6); the run notes a move, "SayGM
          answered: engy was busy"; the meter shows each hedge and its cost, "hedges 2 ($0.03)" (34.12)
never     another model (R-INFER-3); a TEE model's call never reaches an instance the device hasn't verified
          (R-CCTX-2); an agent never names an alternate, as it never names a fallback (§31.9)
offer     the model-failure offer (§7.4) gains "Another provider of this model", once or always, where the
          catalog has one the person may use; always names it as an alternate
switch    hedge: auto | on | off, on HarnessAgentSpec and agent_launch; auto, the default, hedges in runs a
          person attends and not in runs no one attends; the person sets it per agent in Settings › Agents
          (DESIGN-UI.md), and a parent may set it for a child it launches
```

Plan models (§30) and harness models (§7.12) have one provider each and no alternates, and local models none.

#### 34.10 Beside, not in front

**Compaction ahead** (D-PAR-9). Compacting in the run's path takes a large share of a run's time, and preparing the summary while the agent goes on saves most of it; it saves time, not quality (Slipstream):

```text
ahead     at 80% of the compaction trigger (§7.4; the model's working budget once the bench sets one, §31.6),
          the Harness works out whether clearing older tool results will bring the context under; where it
          won't, it prepares the summary in the background, from the context as of that turn, while the
          agent goes on
swap      at the trigger it clears, then swaps the summary in, the turns since it was prepared kept word for
          word; the cache rule (§31.6), the person's words (§33.9) and a call kept with its result hold as before
pause     a run pauses to compact only when a provider refuses a request as too large before the summary is
          ready
lean      context_edit stays the model's, and this is the backstop, as now (Q-HARN-30)
```

**The reviewer** (Q-PAR-7). §31.10's reviewer reads and advises; it never acts, and it gates no outward action, which approvals and the classifier decide (§7.8, §27). Today it is consulted at a few moments: when the agent is stuck, and before it delivers. It now works beside the agent:

```text
steps     where the agent keeps a plan (34.8), the reviewer reviews each finished step beside the next one,
          and its finding arrives as a steer while the next step runs
stuck     its consults at a loop, a failed check or no progress run beside the agent's next turn, the advice
          arriving as a steer
delivery  its delivery consult stays in front of the run's end, which waits for it, with the checks' results
          in hand
cap       all within §31.10's consult cap, 5 a run by default, the delivery consult always keeping one, so a
          paired reviewer costs no more than before; step reviews are on wherever a reviewer is paired, and
          the bench turns them off for a model where they gain nothing on the held-out tasks, since the
          research behind the reviewer found a stronger model helps most at a few moments (§31.3, §31.8)
```

INTEGRATION.md's PAR-17 tests it.

**The checks** (§31.7). A run's checks start at once when its agent replies without calling a tool, each beside the others: the tests, the parses, the read-backs and the report check. The run's end waits for them all, and the delivery consult follows them. A merge of a child's branch is checked as it happens (34.8).

**The record** (D-PAR-10). A turn waits for IC-19's local journal and never for the store. On every plan, entries leave the journal for the store, the hosted one or a holder's, off the turn's path; while the store can't be reached they wait durably in the journal's write queue, never evicted, and leave in order once it can (§7.7). R-HARN-13's rule for Community becomes every plan's.

**The classifier** (D-PAR-10). The safety classifier (§27) still decides an O call before it runs, in auto mode. It decides all of a batch's O calls together, beside the batch's R calls, and a call it leaves to the person is parked (34.6).

#### 34.11 The person and attached sessions

**Never blocking the person** (D-PAR-11). No state of the apps or the console makes the person wait on the Harness. They can type a steer or a follow-up, stop with the Stop pill, start another run or switch sessions at any time (§7.11). A `ui_request` holds only the agent that raised it. The person may leave it unanswered, with Escape or another screen, and it waits under Needs you. A request the person makes mid-run is a steer the agent takes at its next turn, not a wait for the run to end (AsyncLM).

**A busy attached session** (Q-PAR-1, decided by the owner, CO-68). The owner asked for a choice, and an Auto "that just does the right thing", adding: "We don't want to create a ton a parallel sessions for work that should be sequential". So:

```text
choice    a run sent to an attached session that is busy, a turn in progress or a run ahead of it, goes as
          its sender picks: the run request takes when_busy: auto | new_session | queue, and ur run takes
          --when-busy auto|new|queue; auto is the default, which the person changes in Settings › Agents
          (DESIGN-UI.md)
auto      starts a new session only when the run can't collide with the busy one, both of these holding:
          it is separate work, not a follow-up in the thread or program of the session's current work; and
          it works in a different folder, not inside the busy session's (dir), or is sent read-only
          (read_only), in the harness's read-only mode where it has one, Claude Code's plan mode or Codex's
          read-only sandbox; everything else queues
new       a new session of the same harness, in the folder the run works in: Codex's app-server, a new thread
          on its shared daemon; Claude Code's headless mode or its Agent SDK; Antigravity's and Gemini CLI's
          headless modes or ACP, which §7.12's Not used column now leaves for this case alone; under the
          person's own login and plan, with the attached session's permission settings, never wider
limits    at most 2 extra sessions that sidecar started for runs run at a time per device, and past that the
          run queues; a new session only where the harness documents a way to start one, and otherwise the
          run queues, whatever was picked
prompts   its permission prompts reach the asker as §7.12's approvals relay them; a harness that could neither
          relay a prompt nor show it to a person starts no such session, and the run queues
queues    as now: one run at a time, at most 8 waiting, each withdrawable until it starts (Q-HARN-18)
told      the card says which happened and why, with one tap to switch, "Start now instead" or "Queue
          instead", where that's possible: "queued: it continues the current work", "queued: it would write
          in the same folder", "queued: 2 extra sessions already running", "queued: this harness can't start
          another session", "started in a new session: it only reads", "started in a new session: it works
          in another folder"; a new session's progress, steer and stop are its path's (§7.12)
record    the new session is recorded as any session of that harness is, through its hooks and transcript
          (§24.8), its first entry naming the run's thread
```

#### 34.12 Seen, measured and taught

**Seen** (D-PAR-12). The busy dot (DESIGN-UI.md UI-28) shows Waiting only when every agent of the run waits; otherwise Working, with a count of what waits: "Working · 1 waiting on you". The run's card names each wait, what it holds and how long it has waited. A run's result names any wait over 2 minutes: "Waited 4 min on your approval to push".

**Measured** (D-PAR-12, R-PAR-7). The meter (§7.4) gains three figures, each shown once it applies:

```text
[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 23 min | waits 4 min (person 3, provider 1) | parallel 2.4 | hedges 2 ($0.03)
```

- `waits` is the run's time waiting so far, by cause (34.5).
- `parallel` is its work time over its wall time: the time its agents spent in a model call or a tool, and its jobs ran, summed, over the time since the run started.
- `hedges` counts the router's hedged calls and what their second copies cost (34.9).
- §7.6's `usage` carries the same, and the share of the run's time spent inside tools, which bounds what running at once can save (TomasuLLM).

**The bench** (D-PAR-12). The harness bench (§31.4) reports for each task its wall time, its critical path, its time waiting by cause, its share of time inside tools and its parallelism, beside score and cost. It also checks that fan-out pays: a run whose children don't shorten its critical path spent their cost for nothing (Kimi K2.5). It sets per model, each admitted on the held-out tasks as §31.8's settings are:

- **The mechanisms the model sees** (34.1): the bench runs each model with parked results, asking and going on, jobs and pushed answers on and off, paired as Q-AMP-1 pairs the modes, and turns them off for a model where they cost more than 3 points; where they do, it measures each alone on the single-call tests §31.8 uses, and turns off only those that cost (AsyncLM).
- **Asking:** whether the model asks and goes on or asks and waits (34.7).
- **The foreground limit** (34.6), lengthened for a model that polls its jobs.
- **The batching reminder** (below).
- **Step reviews** (34.10): off for a model whose paired reviewer gains nothing by them.

The probe also records each model's first-token times at each provider, by effort and prompt size, from which the bench sets the p95 the router hedges at (34.9).

**Taught** (D-PAR-13). The guided prompt gains a paragraph, and the tool descriptions say the same in their own places:

```text
Make the calls that don't depend on each other in one response. Give independent parts of the work to
children, with what they need. While something waits on the person or a job, go on with what doesn't need
it; its result comes as a message. Never poll: a job's end and a child's answer come by themselves.
```

Models fan out badly unaided, doing everything themselves or splitting work that doesn't split (Kimi K2.5; Anthropic's research system), so the paragraph names what to split, and the bench's critical path shows whether it paid. A guardrail (§31.5) notices 3 consecutive turns that each made one R call taking nothing from the results before it: no path, id or string that first appeared in those results. A guided reminder then suggests making such calls together. Lean mode keeps only the tool descriptions, as Q-HARN-33 keeps reminders for guided mode. The bench measures whether the reminder helps each model (§31.4).

#### 34.13 Degrade, don't stop

A missing optional service fails only the calls that need it, with a message naming it, and the run goes on (D-PAR-14):

- **Web search or fetch** (§21, §22): their calls fail, naming the service.
- **An enclave** (§11): the calls that run there fail.
- **A connected service** (§25): its calls fail.
- **The store** (§7.7): reads come from the cache and writes queue; a read the cache can't answer becomes a job past the foreground limit (34.6), ending when the store can be reached, or at the run's end with DESIGN §11.11's offline error, which names the holder.
- **A remote Harness** (§7.10): the link reconnects, and threads carry the work.

The Harness keeps its own tools bundled, `rg`, `git` and `ssh` (§12, §13, §32), so a run never waits on an install. A command missing from an enclave's image fails its call and names it.

#### 34.14 Who sees what

- Waits, jobs and parked calls, and their events, are entries of the run's record in the person's vault, sealed as session entries are (§24). Only the member's devices read them.
- A parked call's approval request reaches the person's approval-capable devices as any request does (DESIGN §16.6), and so does a new one when its target changed.
- A hedge sends a call's text a second time: to another instance of the same provider, or to an alternate the person named, which reads it under its own label and disclosure (§2.8).
- A writer child's branch is pushed to the repository in EVS with the child's run's provenance, and whoever reads the repository reads the branch.
- A new session for a busy attached session runs on the person's own device under their own plan, and the harness's company sees it as their own use (§7.12).

#### 34.15 Alternatives considered

| Option | For | Against | Verdict |
|---|---|---|---|
| Keep runs waiting on approvals and questions, and run more agents instead | simple | one approval stops all of an agent's work, and people answer at their own pace | rejected (R-PAR-1) |
| Approve whole categories ahead, so nothing waits | no waiting | widens what a run may do without a person, against I-8; a program's scoped standing approval already does this where the person chose it (§29.10) | rejected |
| A parked call that runs on its approval as filed, unchecked | simple | a later call may have changed its target, so it would do what the person never saw (Loopjacking) | rejected; rebuilt and compared, a changed effect asked again |
| A `sequential` flag per tool, or per call by the model | simple; the model knows its intent | orders calls that touch nothing in common, or leaves the order to a model that may mark too little | rejected; keys from the arguments, which the Harness checks (AsyncFC) |
| Start every call early, writes too | sooner still | a response cut by length could leave a write made from truncated arguments; speculation is safe only for what can't do harm (Speculative Actions) | rejected; reads only |
| One foreground limit for every model, or none | simpler | a fixed 30-second limit made one harness poll 334 times (Freehand p. 12, Q-HARN-29); with none, a long build holds the turn | rejected; the bench sets it per model, and a job's end comes as a message, so nothing needs polling |
| Results that come later turned on only for models the bench approves | safe for weaker models | holds every model back from the principle until measured | rejected; on by default, off where the bench finds a cost (34.12) |
| Fail over to any provider of the same model without asking | no provider in front by default | a silent move to another provider, which R-INFER-3 and R-CCTX-2 forbid; another company reads the prompt | rejected; alternates the person names |
| Hedge every call at once | lowest latency | pays for every prompt twice, and adds load that slows everyone (The Tail at Scale) | rejected; one hedge at the p95, in attended runs |
| No hedging, as the brief first had it | no second copy ever | a person waits on the slowest instances, which a hedge at the p95 cuts for about 5% more calls (The Tail at Scale) | rejected (Q-PAR-3) |
| The reviewer in front of every step | catches an error before the next step | holds each step for a stronger model's answer | rejected; beside each step, within its cap (Q-PAR-7) |
| The reviewer only at its old moments, stuck and before delivery | fewest consults; the research found those moments pay most (§31.3) | an error in an early step is found only at the end | rejected; step reviews beside, the bench turning them off where they gain nothing |
| §7.9's 8 concurrent agents a local Harness kept | a known bound | holds back fan-out the budget can pay for | rejected; a backstop of 32 a run (Q-PAR-9) |
| A shared workspace for every child, writes ordered by keys | no copies | two writers in one repository interleave edits and break each other's builds | rejected as the default; `workspace: shared` opts in |
| Own branches with no check of the merged result | faster | branches that pass alone can fail together (Passes Alone, Fails Together) | rejected; the merged tree is checked |
| A run for a busy attached session always queues, as Q-HARN-18 decided | it joins the session the person sees | the run waits, perhaps for hours, while the person works there | rejected as the only way; Queue stays the sender's choice, and Auto's for work that could collide (Q-PAR-1) |
| A run for a busy attached session always starts a new session | no waiting | "a ton a parallel sessions for work that should be sequential" (CO-68), and writers colliding in one folder | rejected; Auto starts one only for separate work in another folder or sent read-only, at most 2 extra a device (Q-PAR-1) |
| Ask and wait, as §33.5 had it | the agent never does work the answer changes | the agent stops while it could read, test or prepare; most of its work doesn't turn on the answer (When Should AI Agents Ask?) | rejected as the default; the bench may set a model to it (Q-PAR-2) |
| Waits left in each component, each with its own events | no new helper | no one place to see, bound and measure them, and no register to check | rejected (D-PAR-1) |

#### 34.16 Decisions proposed

**D-PAR-1 (proposed).** Every wait in the Harness goes through one helper, `Wait`, which names its cause, what it waits on and what it holds, emits `wait` as it starts and ends, enforces its deadline and runs its written default; Appendix K lists every wait in this design with what goes on meanwhile, its deadline and its default, and a test fails where the code and the register disagree (34.5). *Why:* R-PAR-6, R-PAR-8; a wait no one lists is one no one bounds.

**D-PAR-2 (proposed).** A call that needs the person, an O tool's approval, `compute_budget_raise`, a confirmation, a disclosure a tool needs, a search's personal-data match or a connection request, is parked: it answers at once and holds no key. Once the person approves, the Harness rebuilds the call and compares its effect with what they approved: a changed effect goes back to them as a new approval, and otherwise the call runs, checked at that moment. Its result, the denial or the expiry comes as a message between turns. A parked call outlives its run and expires with its approval request, or after 24 hours where it has none; nothing runs before its approval (34.6). *Why:* R-PAR-1; DESIGN's `Authorize` already answers pending (DESIGN §5.4); Loopjacking, for binding the approval to what the person saw.

**D-PAR-3 (proposed).** `ask_person` in an attended run answers at once, and the answer arrives as a steer or a follow-up; an agent may withdraw a question it has settled itself, the card closing as "Withdrawn: <why>"; a run no one attends keeps §33.5's rules; the bench may set a model to ask and wait (34.7). *Why:* Q-PAR-2, decided by the owner (CO-68); R-PAR-1; When Should AI Agents Ask?.

**D-PAR-4 (proposed).** Each tool names the keys a call touches from its arguments, a tool that names none writing every key, and a command that redirects, pipes into a writer or edits in place writing what it names, or else its workspace; keys nest, a workspace or repo containing its files; a batch runs at once but for calls whose keys conflict, which run in call order; the mutation queue is per key; an R call starts as its arguments complete in the stream while the calls before it are R calls, W and O calls when the response ends (34.6). *Why:* R-PAR-2, R-PAR-5; AsyncFC, LLMCompiler, Speculative Actions.

**D-PAR-5 (proposed).** A call still running at its foreground limit, 30 s unless the bench sets another, becomes a job that goes on while the agent does, its end arriving as a message between turns; `background: true` starts any call as one; `job_read`, `job_wait` and `job_stop`; 8 jobs at once per agent, the rest queued and shown (34.6). *Why:* Q-PAR-5, Q-PAR-6; R-PAR-1; TomasuLLM.

**D-PAR-6 (proposed).** A child's final answer reaches its parent as a message when it ends; `agent_wait(agents, any|all, timeout?)` stays for a parent with nothing else to do; a launch carries what the child needs, and children whose paths touch the same files or modules are told of each other; a writer child in a git repository works on its own branch in a copy of its parent's worktree, which the parent merges and the Harness checks merged; a child's questions and approvals go to the person directly; depth stays at 4, §7.9's 8 concurrent agents go, and a backstop of 32 agents at work a run makes a launch past it wait, cause `agent`, never refused (34.8). *Why:* Q-PAR-4; R-PAR-2 to R-PAR-4; Kimi K2.5, Anthropic's research system; Passes Alone, Fails Together.

**D-PAR-7 (proposed).** A plan's steps may name the steps they need and what they make, and a step may carry a launch; the Harness launches every such step whose needs are met at once, a failed step stopping only those that need it; the plan view shows the lanes and the critical path; a program keeps its plan's graph, so a re-run fans out the same way (34.8). *Why:* R-PAR-2; Flash-Searcher, Kimi K2.5, AsyncFC.

**D-PAR-8 (proposed).** Failover is always on: the router moves a refused call to another instance of its model, and to another provider's entry only where the person named it as an alternate, of the same label, the badge naming who answered; never to another model. With `hedge: auto`, the default, a call in a run a person attends with no first token at the model's p95 is hedged once to another instance or alternate, the first answer kept, and a run no one attends has no hedge; `on` and `off` set it per agent; the router measures the p95 from the device's own calls per model, provider and prompt-size band, the catalog's figures standing in until a band has 50 calls; the meter shows each hedge and its cost (34.9). *Why:* Q-PAR-3; R-PAR-4; R-INFER-3 and R-CCTX-2 forbid a silent move to another provider; The Tail at Scale.

**D-PAR-9 (proposed).** At 80% of the compaction trigger the summary is prepared in the background, and swapped in at the trigger with the turns since kept word for word; a run pauses to compact only when a provider refuses a request as too large first (34.10). *Why:* R-PAR-4; Slipstream.

**D-PAR-10 (proposed).** The reviewer reviews each finished plan step beside the next one and consults beside the agent's next turn when it is stuck, its findings arriving as steers, within its consult cap, and its delivery consult stays before the run's end; a run's checks start at once, each beside the others; a turn waits for IC-19's local journal and never for the store, on every plan; the safety classifier decides a batch's O calls together, beside its R calls (34.10; INTEGRATION.md's PAR-17). *Why:* Q-PAR-7; R-PAR-4.

**D-PAR-11 (proposed).** The person is never made to wait on the Harness: they can type, steer, stop, start another run or switch sessions at any time, and a `ui_request` holds only the agent that raised it. A run for a busy attached session goes as its sender picks, `when_busy: auto | new_session | queue`, Auto by default: Auto starts a new session only for separate work that works in another folder or is sent read-only; at most 2 extra sessions run per device, and a new session only where the harness documents a way; everything else queues; the card says which and why, with one tap to switch (34.11). *Why:* Q-PAR-1, decided by the owner (CO-68); R-PAR-5.

**D-PAR-12 (proposed).** The busy dot shows Waiting only when every agent of the run waits; the run's card names each wait; the meter adds waits by cause, parallelism and hedges; a result names any wait over 2 minutes. The mechanisms the model doesn't see are always on, and those it sees, parked results, asking and going on, jobs and pushed answers, are on by default; the bench measures each model with them on and off, paired, and turns them off where they cost more than 3 points; it reports wall time, the critical path, waits, the share of time in tools and parallelism, and sets per model asking and waiting, the foreground limit, the batching reminder and step reviews (34.1, 34.12). *Why:* R-PAR-6, R-PAR-7; AsyncLM, TomasuLLM.

**D-PAR-13 (proposed).** The guided prompt and the tool descriptions teach making independent calls together, giving independent parts to children, going on while something waits and never polling; a guardrail notices runs of single independent R calls, and a guided reminder suggests batching; lean mode keeps only the tool descriptions (34.12). *Why:* R-PAR-2; Q-HARN-33 keeps reminders for guided mode; LLMCompiler; Kimi K2.5.

**D-PAR-14 (proposed).** A missing optional service fails only the calls that need it, naming it, and the run goes on; the Harness keeps its tools bundled, so no run waits on an install (34.13). *Why:* R-PAR-3.

#### 34.17 Questions

**Q-PAR-1.** A run is sent to an attached session that is busy. Start a new session, or queue? *Options:* (a) start a new session of the same harness where the harness documents a way, queue where it can't; (b) queue, as now (Q-HARN-18); (c) the sender picks New session, Queue or Auto, Auto starting a new session only when the run can't collide with the busy one. *Answer:* (c). **Decided by the owner 2026-12-06 (CO-68):** first "Queue, as now"; then, while the next questions were being asked: "Can the user choose new session versus queeu in current session? It would be nice to have some kind of auto mode that just does the right thing. We don't want to create a ton a parallel sessions for work that should be sequential"; then, asked how Auto should decide, "Rules, same folder queues (Recommended)", whose option read: "Auto starts a new session only when the run can't collide with the busy one. It must be separate work (not a follow-up in the same thread or program), and either work in a different folder or only read (sent read-only). Everything else queues, and at most 2 extra sessions run per device. The card says which and why, with one tap to switch." So the run request takes `when_busy: auto | new_session | queue`, Auto by default, which the person changes in Settings › Agents; a new session starts only where the harness documents a way; and the card says which happened and why (34.11). It changes Q-HARN-18's "The run queues and starts when the session finishes its current work" and Q-HARN-16's "The task joins the open session that runs sidecar and shows in that terminal" only for the runs that the sender or Auto starts in a new session (Appendix H). *Decider:* owner, decided (CO-68).

**Q-PAR-2.** Should `ask_person` stop an attended run? *Options:* (a) no: ask and go on, the answer arriving as a message, the agent able to withdraw a question it settles itself, and the bench setting a model back to waiting where its intent tasks show it doing work the answer changes; (b) yes, as §33.5 has it. *Answer:* (a). **Decided by the owner 2026-12-06 (CO-68):** "Ask and keep going (Recommended)". Most of an agent's work, reading, testing and preparing, doesn't turn on the answer, and an agent that keeps working after it asks, and withdraws what it settles, costs the person less (When Should AI Agents Ask?). It changes CO-66's answer to Q-INTENT-1, "the run waiting" (Appendix H). *Decider:* owner, decided (CO-68).

**Q-PAR-3.** Hedged model calls? *Options:* (a) failover on everywhere; in a run a person attends, one hedge per call at the model's p95 first-token time, to another instance or a named alternate; none in a run no one attends; the meter showing each hedge and its cost; (b) hedging off by default, the person or a parent turning it on; (c) hedging on everywhere; (d) neither. *Answer:* (a). Waiting for the p95 before a second copy sends one for only about 5% of calls, and in Google's tests a late hedge cut the slowest requests' time many times over for a few percent more load (The Tail at Scale); a person waiting is where that time matters, and a run no one attends gains nothing for the cost. Failover or a hedge to another provider the person didn't name would be a silent move to another provider, which R-INFER-3 and R-CCTX-2 forbid and which only the owner could allow, since they come from CO-2 and CO-18; an alternate the person named is not silent, as §31.9's fallback isn't. *Decider:* peer review.

**Q-PAR-4.** Own workspaces for writer children by default? *Options:* (a) yes in a git repository: a copy of the parent's worktree on a branch of the child's own, pushed back when it ends and merged by the parent, the merged tree checked and children told of siblings whose paths overlap; children that write nothing read the parent's workspace; `workspace: shared` opts out; (b) one shared workspace, writes ordered by keys; (c) a copy for every child. *Answer:* (a). Keys order calls, not intentions: two writers editing one tree break each other's builds between their calls. Own branches don't catch changes that merge cleanly and fail together, which built cases showed in 97% of runs and real pull requests in 1 of 834 (Passes Alone, Fails Together), so the merged result is checked and siblings are told of each other. ur git has no `git worktree` (§13.5), so the copy is the Harness's. *Decider:* peer review.

**Q-PAR-5.** The foreground limit before a call becomes a job? *Options:* (a) 30 s, the bench setting it per model, and any call may start as a job; (b) 120 s, `bash`'s default time limit; (c) none: a call runs to its own time limit. *Answer:* (a). Most coding calls end within a few seconds and a long tail runs for minutes (TomasuLLM), so 30 s moves only the tail into jobs. The model's own `timeout_s` stays the hard stop (Q-HARN-29), and a job's end comes as a message, so a short limit makes no one poll; the bench lengthens it for a model that polls anyway. *Decider:* peer review.

**Q-PAR-6.** How many jobs at once per agent? *Options:* (a) 8, the rest queued and shown, an enclave's shape raising it; (b) no cap but the budget; (c) 2. *Answer:* (a). A phone or a browser runs few at once, and an enclave sized for builds runs more. *Decider:* peer review.

**Q-PAR-7.** The reviewer: beside or in front? *Options:* (a) beside each step: it reviews each finished plan step beside the next one, and its stuck consults run beside the agent's next turn, its findings arriving as steers, within its consult cap; its delivery consult stays before the run's end; it gates no outward action; (b) in front of every step; (c) beside everything, the run ending without the delivery consult. *Answer:* (a). In front of every step it would hold each step for a stronger model's answer; beside, it costs no time, and the cap, which always keeps the delivery consult, keeps its cost where it was. The brief also had it gate outward actions, but §31.10's reviewer never acts, and approvals and the classifier decide actions (§7.8, §27), so it gates none. The delivery consult is where a stronger model gains most (§31.3), and the bench turns step reviews off for a model they don't help. *Decider:* peer review.

**Q-PAR-8.** What happens to parked calls when the run ends? *Options:* (a) they stay parked; an approval runs the call and resumes the run; they expire with their approval request, or after 24 hours where they have none; (b) they are withdrawn with the run; (c) a run can't end while it has parked calls. *Answer:* (a). The person decides at their own pace, which may come after the agent's other work is done, and an expiry ends what they never decide. *Decider:* peer review.

**Q-PAR-9.** How many agents may a run have at once? *Options:* (a) 4 levels deep, as now; no fixed width, the run's budget and the providers' limits bounding it, and a backstop of 32 agents at work a run, a launch past which waits through the wait helper with cause `agent`, visible like any other wait; (b) §7.9's 8 concurrent agents a local Harness, as now; (c) no limit at all. *Answer:* (a). Depth guards against recursion, so it stays. A fixed 8 would hold back fan-out that the budget can pay for and the providers can serve; with no limit, one runaway loop of launches could start hundreds of agents before its budget stopped it. *Decider:* peer review.

#### 34.18 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Weaker models do worse when results arrive out of turn: prompted GPT-4o-mini fell from 55.08% to 41.44% (AsyncLM) | medium | lower scores for those models | results arrive only between turns, never mid-generation; the bench runs each model with these results on and off, paired, and turns them off where they cost more than 3 points (34.12) |
| A parked call runs after a later call changed its target | medium | an approved action would do what the person never saw (Loopjacking) | the call is rebuilt and its effect compared with what was approved; a changed effect goes back to the person as a new approval; the approval is spent when the call runs |
| An agent goes on with work that a denial or an answer makes useless | medium | spend and time wasted | the parked result and the guided prompt say to leave what the decision changes; the bench measures it, and may set a model to ask and wait (Q-PAR-2) |
| The person approves long after, out of context | medium | an action they no longer want | the card shows the call whole and the run's state; it expires with its request (DESIGN §16.8) |
| Models poll their jobs | medium | cost, as Freehand's 334 calls | a job's end comes as a message; `job_wait`; the loop guard (§31.5) catches repeated `job_read`; the bench lengthens the foreground limit for a model that polls |
| Keys miss a dependency, such as a command that reads a file another call writes | low | a read sees a file before or after a write | `bash` writes its workspace unless its command is on the read-only list; a key covers those beneath it; a tool with no keys writes every key |
| Writer children's changes merge cleanly and fail together | medium | a broken result the branches' own checks passed (Passes Alone, Fails Together) | the merged tree is checked as it is merged, and again at the run's end; siblings whose paths overlap are told of each other at launch |
| Children fan out where the work doesn't split, or do everything themselves (Kimi K2.5) | medium | cost without time saved | the guided paragraph says what to split; the bench checks that children shorten the critical path |
| More children and jobs spend the budget sooner | medium | a run uses its budget faster | the run's budget bounds them; the meter; the backstop of 32 agents a run |
| Step reviews spend the reviewer's consults before the run is stuck | medium | fewer consults left for when the agent is stuck | the delivery consult always keeps one; the bench turns step reviews off for a model they don't help |
| Hedges add cost | low | about 5% of an attended run's calls paid twice (The Tail at Scale) | at most one hedge a call, at the p95, only where a person waits; each hedge on the meter; the person's switch |
| A new session for a busy attached session uses the person's plan twice at once | medium | the plan's limit is reached sooner | Auto starts one only for separate work in another folder or sent read-only, at most 2 extra a device; the card says which and why; the plan's limit comes back in the run's result (§7.12) |
| An alternate sends the prompt to another company | low | a provider reads a call the person sent elsewhere | only an alternate the person named, of the same label, with its disclosure acknowledged; the badge names it |
| The register drifts from the code | medium | a wait no one sees or bounds | the test and the vet analyzer (34.5); R-PAR-8 |

#### 34.19 Phasing

This section lands in the second pass, after the current design, M11 to M16, has landed, and changes nothing those milestones build. Within the second pass it comes in three steps, each after the milestone whose part it amends:

1. **With the loop** (M11's): the wait helper, Appendix K and its check; parked calls with the effect check; asking and going on, with withdrawal; keys and early start; jobs; children's answers as messages, siblings told of each other, `agent_wait`'s new form and queued launches; wait events, the meter's figures, the run's card and the busy dot; the guided paragraph and the batching reminder; and the sender's choice for a busy attached session, with Auto and its new sessions.
2. **On M12a's, M12b's and M13a's parts**: own workspaces for writer children with the merged check, on M13a's merge; plans and programs as graphs, on M13a's programs; compaction ahead, on M11's two stages and M12a's working budgets; alternates, failover and hedging, on M12b's direct path, where two providers of one model first exist, and M15's TEE path for its instances; the reviewer beside each step, on M12a's reviewer; the classifier's batches, on M13a's classifier; and the record off the path on every plan.
3. **With the bench**: its wall time, critical path, waits and parallelism, the paired runs with the seen mechanisms on and off, and its per-model settings.

Until the bench has measured a model, every mechanism here is on for it, as the principle asks. §19.4 counts the effort.
### To become DESIGN-COMPUTE.md Appendix K. The waits register

Folded in, this is `## Appendix K. The waits register`, after Appendix J.

Every wait in this design that holds an agent's or a person's work, a call, an agent, a run, a session or a request the person made, as it stands once §34 is folded in (D-PAR-1, R-PAR-8). Rows are grouped by the part of the design they belong to, in its order. Each row's id, `K-n`, is what the code's `Wait` names (§34.5), and INTEGRATION.md's PAR-14 checks that the two agree. A design change adds or changes its rows here in the same change (R-PAR-8).

- **CO-67** marks a row that §34 changed ("changed"), added ("new"), or gave a default the design hadn't stated ("bounded"), with the decision that did it.
- **The run's other work** is the agent's other calls, jobs and turns, and the run's other agents.
- **None: …** says why a wait has no deadline (R-PAR-6).
- **Not listed**, since they hold no one's call: refusals that fail a call at once, such as a stale policy, a rate limit, a cap or a spent balance, where the caller decides what to do next; and waits inside URnetwork's servers, such as settlement, the treasury, payment markets and the indexer enclave's own service (§9, §10, §11.10, §14). The person's own commands, which ask only the person, are one row (K-51).

| # | Wait | Section | Holds | Meanwhile | Deadline | At the deadline | Cause | CO-67 |
|---|---|---|---|---|---|---|---|---|
| K-1 | A disclosure a call needs, in a run the person attends: a model without a TEE, web search, a service's connection, support, a harness's runs, an enclave's provider | §2.8, §6.4, §21.6, §25.12, §28.13 | the call, parked; the agent alone where its own model needs it | the run's other work | 24 hours | the call fails `disclosure_required`, as a message; in a run no one attends it fails at once and the run goes on | person | changed: D-PAR-2, D-PAR-14 |
| K-2 | Vendor collateral, fetched when the cache's copy is over a day old | §5.7 | the call, its verification | the run's other work; local inference | the fetch's own limit | an item past the policy's maximum age is refused: `tee_unverified` | provider | — |
| K-3 | A call naming a catalog version the broker no longer takes | §6.3 | the call | the run's other work | the catalog's fetch | asked again under the current catalog | provider | — |
| K-4 | A TEE call's attestation: the instance list and evidence, read over the device's own session and verified before the request is sealed | §5.3, §6.6 | the call | the run's other work; a pass serves its instance 10 minutes | the evidence fetch's own limit | no instance passes: `tee_unverified`, and K-17's offer | provider | — |
| K-5 | A model call's first token | §6.4, §34.9 | the agent | the agent's jobs and parked calls; the run's other agents | the model's p95 first-token time for its provider and prompt-size band | with `hedge: auto` in a run a person attends, one hedge to another instance or a named alternate, the first answer kept; else the call runs on to K-6's limits | provider | changed: D-PAR-8 |
| K-6 | A model call's stream | §6.6 | the agent | as K-5 | a direct call's 9 minutes from its nonce; a TEE stream kept open by a comment every 15 s, under the load balancer's stall timeout | the device ends the stream; the provider bills what it served | provider | — |
| K-7 | A rate or capacity refusal | §6.4, §7.4, §34.9 | the agent | as K-5 | 3 tries, 2 s base | another instance, or a named alternate, at once; then the backoff; then K-17's offer | provider | changed: D-PAR-8 |
| K-8 | `held`: the network's open holds or budget reservations, or its projection being rebuilt, in the way | §6.6, §7.4, §9.7 | the agent | as K-5 | the retry time the broker gives, at most 3 times | the error, and K-17's offer | provider | — |
| K-9 | A direct call's retry after a lost answer | §6.6 | the retry | as K-5 | the earlier nonce's window, then the provider's lookup | the earlier hold released at no charge, and the retry signed | provider | — |
| K-10 | An agents' enclave's remote calls while it lacks the member's cache secret | §6.6 | the call | the run's other work | none: a sponsor's device seals one at its next sync | — | device | — |
| K-11 | A local model's call, waiting for the device's engine: one call at a time on a phone, two on a desktop | §6.5 | the agent | agents on other models | none: whole calls, in arrival order | — | provider | — |
| K-12 | A local model's files before first use: the engine and its plugins or module, and the model's chunks, each checked | §6.5 | the person's request, or the call | remote models; the person's other work | none: the download shows its progress | a chunk failing its check is fetched twice more, then `download_corrupt` | provider | — |
| K-13 | A phone app in the background: its runs pause at an item boundary | §6.5, §20.7 | the app's runs | the daemon's and enclaves' runs | none: the app's return to the foreground | the call in flight is canceled, and retried then | device | — |
| K-14 | ur.io: the browser's one engine Worker serving another network's tab | §6.5 | the person's request: that tab's local model | remote models | none: the other tab's release | — | provider | — |
| K-15 | ur.io: an engine call with no event | §6.5 | the call | the run's other work | 30 s | `engine_failed`: the engine Worker restarted, the call retried once | provider | — |
| K-16 | ur.io: a tab the browser discarded | §6.5 | the run, stopped as `page_closed` | — | none: the page's next load | resumed at the person's word | person | — |
| K-17 | The model-failure offer, and the offers after a `loop`, `check_failed` or no-progress stop | §7.4, §31.5, §31.9 | the agent | the run's other agents and jobs; the person can type, steer or stop | none where the person attends: the agent has no model to run on | in a run no one attends, the agent ends with the error, which its result names | person | changed: D-PAR-11 |
| K-18 | Any other `ui_request`: select, confirm or input | §7.6 | the agent that raised it | the run's other work | none: the person's pace, holding only that agent | — | person | changed: D-PAR-11 |
| K-19 | A call behind a call of its batch whose keys conflict; the mutation queue | §7.4, §34.6 | the call | the batch's other calls | the earlier call's end, or its job's | it runs | key | changed: D-PAR-4 |
| K-20 | A W or O call, and the calls after it, waiting for the response to end | §7.4, §34.6 | the call | the R calls before it, started early | the response's end | it runs; a response cut by length fails every call it carries | provider | changed: D-PAR-4 |
| K-21 | A call past its foreground limit | §34.6 | the call | the batch's other calls | 30 s, or the bench's for the model | it becomes a job | job | new: D-PAR-5 |
| K-22 | A command's time limit: `bash`'s `timeout_s`, `ssh_exec`'s timeout | §7.5, §12.8 | the job, past the foreground limit | the agent goes on | `timeout_s`, 120 s by default, 1 to 86,400 | stopped, its output so far returned, `timed_out` | job | changed: D-PAR-5 |
| K-23 | A job queued past the agent's 8 | §34.6 | the job | the agent and its other jobs | a running job's end; the run's end withdraws it | it starts | job | new: D-PAR-5 |
| K-24 | `job_wait` | §34.6 | the agent | its jobs; the run's other agents | its timeout | returns those ended so far | job | new: D-PAR-5 |
| K-25 | A run that pauses to compact | §7.4, §31.6, §34.10 | the agent | the run's other agents and jobs | the summary call's own limits | K-17's offer | provider | changed: D-PAR-9 |
| K-26 | A model call before its context is journaled, and a run's mark or taint before the data that caused it leaves the daemon | §2.4 (IC-19), §8.9, §24.5 | the call | — | a local fsync | a call whose context can't be journaled isn't made | store | — |
| K-27 | A record entry's push to the store | §7.7, §24.5, §34.10 | nothing: a turn waits only for K-26 | the run goes on | none: entries wait in the journal's queue, never evicted, until the store can be reached | they leave in order | store | changed: D-PAR-10 |
| K-28 | A read the cache can't answer while the store can't be reached, in a run or an enclave | §7.7, §11.9, §34.13 | the call, a job past the foreground limit | the run goes on; writes queue | the run's end | DESIGN §11.11's offline error, naming the holder | store | changed: D-PAR-5, D-PAR-14 |
| K-29 | DESIGN's own O tools in the Harness: `mail_send` to a new recipient, `tls_publish`, `bridge_expose` and the rest of DESIGN §16.5's O tier | §7.8; DESIGN §16.5, §16.6 | the call, parked | the run's other work | its request's not_after (DESIGN §16.8) | expires unrun, as a message | approval | changed: D-PAR-2 |
| K-30 | A person's confirmation: `enclave_stop`, or `agent_stop` of an agent the run didn't launch, from a tainted run; `harness_continue` | §7.5, §7.10, §11.11, §24.7 | the call, parked | the run's other work | 24 hours | expires unrun, as a message | person | changed: D-PAR-2 |
| K-31 | Held versions: a tainted run's EVS versions kept from an enclave's agents' container | §7.8, §20.4 | the versions, never the agent, which reads the last version not held, marked `held` | the agent works on | none: the sponsor's release, which the agent may ask for | released by kind 24 (K-57) | approval | — |
| K-32 | A child's end, through `agent_wait` | §7.9, §7.10, §34.8 | the parent, only while it calls `agent_wait` | the children; their answers arrive as messages without it | its timeout, 10 minutes unless set | returns those ended so far | agent | changed: D-PAR-6 |
| K-33 | A launch past the run's backstop of 32 agents at work, or an agent woken past it | §7.9, §20.7, §34.8 | the child, queued | the parent and the other agents | a running agent's end; the run's end withdraws it | it starts | agent | changed: D-PAR-6, Q-PAR-9 (was 8 a local Harness) |
| K-34 | A prompt to an agent no link drives, an external harness's, by thread | §7.10, §20.9 | nothing of the caller's: the prompt waits in the thread | the caller goes on | none: that harness's next turn | — | session | — |
| K-35 | A run for a busy attached session that queues: its sender picked Queue; Auto found it continues the session's work, or would write in the same folder; 2 extra sessions already run on the device; or the harness can start no second session | §7.12, §34.11 | the run request, queued | the asker goes on; the card says why, with "Start now instead" where that's possible | none: the session's current work; withdrawable until it starts | it starts | session | changed: D-PAR-11, Q-PAR-1 (CO-68) |
| K-36 | An idle session reached by the fallback | §7.12 | the run request | the asker goes on | none: the session's next turn, which the asker is told | — | session | — |
| K-37 | A session's device away: no answer within a minute | §7.12 | the run request | the asker goes on | none: the device's return; withdrawable | — | device | — |
| K-38 | A session's permission prompt, relayed | §7.12 | the run in that session | the asker's other work | 75 s for Claude Code's PermissionRequest hook (DESIGN §16.7); the session's own elsewhere | the prompt stays at the session's terminal, and the asker is told | person | — |
| K-39 | A permission prompt that can't be relayed: Grok Build's, Gemini CLI's | §7.12 | the run in that session | the asker's other work | none: the person at that device | — | session | — |
| K-40 | `harness_run_wait`, and `ur run` until its result | §7.5, §15.1, §15.2 | the agent, or the person's command | the session runs | its timeout; for `ur run`, none: the person may stop it | the progress so far | session | — |
| K-41 | Several sessions offer the model named: the asker picks | §6.4, §7.12, §15.1 | the run request | — | none: the asker's pick | — | person | — |
| K-42 | A repeated gateway request, joining the call in flight | §8.5 | the repeat | — | the call in flight's end | a repeat once its key is dropped is a new call | provider | — |
| K-43 | A planned daemon restart, for calls in flight | §8.5 | the restart | the calls in flight finish | 10 minutes | it restarts | provider | — |
| K-44 | An enclave's provisioning | §11.6, §11.7 | the person's request, or the agent's call, a job past the foreground limit | the person's and the agent's other work | `requested` and `creating` 15 minutes each; `attesting`, `provisioned` and `joining` 10 each | the VM destroyed, `failed`, uncharged, and the person told why | provider | changed: D-PAR-5 |
| K-45 | A lost incarnation with no keeper, or a keeper's restart outside its rule | §11.7 | the enclave's next incarnation | the person's other devices and enclaves | none: a person's device, paged | — | device | — |
| K-46 | A keeper's restart where `self_admit` is off | §11.4 | the next incarnation | — | none: an Owner's or Admin's cosign | — | approval | — |
| K-47 | A lost incarnation's open runs | §24.7 | the runs | — | none: the next incarnation's admission | each continued by its own agent there | device | — |
| K-48 | The cloud wizard's sign-in, and a cloud VM's enrollment within its invite | §11.3, §11.7 | the person's request | — | the invite's life, minutes | another invite, which the VM reads at its next boot | person | — |
| K-49 | A `root` login | §12.8, §16.5 | the session | — | none: the person's confirmation on /dev/tty or a presence key | refused until then | person | — |
| K-50 | Another member's login, or a login under a rule with `check` | §12.5 | the session | — | none: the sponsor's grant, or an approval-capable device or presence key; the check period, 12 hours by default, bounds a decision's reuse | refused until then | approval | — |
| K-51 | The person's own command, confirmed on /dev/tty or in an app: `ur models set`, `ur program`, `ur plan`, `ur connect`, `ur install`'s asks and the rest §15.1 names | §15.1 and the sections it names | the person's command | — | none: the person at the terminal or the screen | — | person | — |
| K-52 | The first act that needs an authorization feature the network hasn't turned on | §16.6 | the person's request | the prompt names who can turn it on | none: an Owner or Admin | — | person | — |
| K-53 | A release that lacks a feature a base turns on: `upgrade_required` | §16.6 | the device: it applies, approves and publishes nothing past the base | what it holds stays readable | none: its update | it resumes at the base | device | — |
| K-54 | An enclave create or start (kind 19), egress `direct` (kind 20) or delete (kind 22), after its provider's disclosure | §11.7, §11.8, §11.11, §16.3 | the call, parked, or the person's request | the run's other work | its request's not_after | expires unrun, as a message | approval | changed: D-PAR-2 |
| K-55 | A budget raise (kind 21) | §7.4, §7.5, §16.3 | the call, parked; the agent, out of budget, has nothing to run on | the run's other agents | its request's not_after | expires unrun, as a message | approval | changed: D-PAR-2 |
| K-56 | A URL a tainted run composed (kind 23), and its fetches past 10 a turn | §22.5, §16.3 | the call, parked | the run's other work | its request's not_after; the count resets at the person's next input | expires unrun, as a message | approval | changed: D-PAR-2 |
| K-57 | A tainted run's send, a release of held versions, or a crossing (kind 24) | §7.8, §7.10, §7.12, §16.3 | the call, parked | the run's other work | its request's not_after | expires unrun, as a message | approval | changed: D-PAR-2 |
| K-58 | A calendar write from a tainted run, or to an event with attendees (kind 25) | §23.9, §16.3 | the call, parked | the run's other work | its request's not_after | expires unrun, as a message | approval | changed: D-PAR-2 |
| K-59 | A connected service's write or send from a tainted run (kind 26) | §25.10, §16.3 | the call, parked | the run's other work | its request's not_after | expires unrun, as a message | approval | changed: D-PAR-2 |
| K-60 | The safety classifier, deciding first in auto mode | §27.4, §27.5 | the call | the batch's R calls; the run's other work | 10 s | the verdict is ask, reason `unavailable`: the person decides, the call parked | approval | changed: D-PAR-10 |
| K-61 | A message for a busy agent, queued for its next turn | §20.7 | nothing of the sender's: the message | the agent's turn | the turn's end | taken at the next turn | agent | — |
| K-62 | A message for an agent whose run is closed or whose host is down | §20.7 | nothing of the sender's: the message, in the inbox, `agent_send` answering the recipient's state | the sender goes on | none: the run's reopening | taken once, within the wake limit | device | — |
| K-63 | A message from outside the agent's member that answers no thread it opened | §20.7 | the message | — | none: the next turn its person drives | taken then | person | — |
| K-64 | A match on an untrusted writer's status, or several matches, for a message to "the agent working on X" | §20.8 | the person's request | — | none: the person's pick | — | person | — |
| K-65 | A search's personal-data match, in a run the person attends | §21.6 | the call, parked | the run's other work | 24 hours | refused, as a message | person | changed: D-PAR-2 |
| K-66 | A search's answer | §21.5 | the call | the run's other work | 30 s | `timeout`, charged if the payment settled (§21.8) | provider | — |
| K-67 | A search the gateway answers `429` | §21.9 | the call | the run's other work | its `Retry-After` | retried through the same exit, never another | provider | — |
| K-68 | A page's fetch | §22.4 | the call | the run's other work | 20 s in all | the page cut, `truncated` set | provider | — |
| K-69 | A calendar provider's answer | §23.7 | the call | the run's other work | 20 s a request | `timeout`; a write's receipt stays sending | provider | — |
| K-70 | A calendar write whose answer was lost, settled by a read | §23.9 | that event's writes | other events | 20 s after the receipt | settled by a read where the provider allows one, else uncertain | provider | — |
| K-71 | An uncertain calendar write: the person's Applied or Not applied | §23.9 | writes to that event, answering `reconcile_required` | other events | none: the person's answer | — | person | — |
| K-72 | Events with no writable link, offered as proposals | §23.8, §23.11 | nothing of the agent's: the proposed events | the agent goes on | none: the person adds them by hand | — | person | — |
| K-73 | A connection's sign-in, until its redirect lands on the device | §25.5 | the person's request | the provider's sign-in, in the person's own browser | 10 minutes, the flow's state and verifier | dropped; the person starts again | person | — |
| K-74 | A connection request, or a connection not yet usable on this device | §25.7, §25.9 | the call, parked | the run's other work | 24 hours | expires, as a message | person | changed: D-PAR-2 (was 10 minutes while attached) |
| K-75 | A device or incarnation with no sealed copy of a token, a plan's login or a calendar link's secret | §25.6 | the call | it answers as Use on this device does | none: a device that holds it seals one at its next sync | — | device | — |
| K-76 | A strict provider's refresh in flight on another device | §25.7, §30.6 | the call | — | 30 s, plus any grace | marked rejected for a lost refresh; the person asked to connect again | device | — |
| K-77 | A connection's kept exit not answering | §25.8, §23.7 | the call | — | 20 s | the next exit by the same rule, which the other devices follow | device | — |
| K-78 | A `service_call`'s answer | §25.8 | the call | the run's other work | 20 s a call | `timeout` | provider | — |
| K-79 | A device's listeners before `listeners:publish` is acknowledged and, on a desktop, its first list confirmed; a tagged sidecar's until an Owner or Admin acknowledges | §26.6 | the device's list, published withheld | other devices show it waiting | none: the person's act | — | person | — |
| K-80 | A viewer's Ask for reach to a blocked entry | §26.7 | the person's request | — | none: the approvers' pace | — | approval | — |
| K-81 | A message to support that needs an approval (kind 27) | §28.8 | the call, parked: `support_send` answers at once, as it always has | the run's other work | its request's not_after; a post unanswered 7 days becomes uncertain | sent on approval, as a message; an uncertain post never resent but by the person | approval | changed: D-PAR-2 (its outcome now comes as a message) |
| K-82 | A support message in the outbox while the feedback service is down | §28.14 | nothing of the agent's: `support_send` answered `queued` | the agent goes on | 7 days, retried from a minute up to an hour | gives up; the agent's next turn and the conversation say not sent | provider | — |
| K-83 | Scheduling (kind 29) or sharing (kind 28) a program | §29.10, §29.11, §16.3 | the person's request | — | its request's not_after | — | approval | — |
| K-84 | A scheduled run due while its runner is off | §29.10 | the scheduled run | — | the catch-up window, 6 hours by default, 0 to 24 | skipped, and the list says so | device | — |
| K-85 | A scheduled run whose program changed since its standing approval | §29.10 | the run, at its start | — | the pause limit, 24 hours by default | stops as `paused_timeout` | approval | — |
| K-86 | A scheduled run's action outside its scope, one a person decides for another reason, or any outward action after untrusted input | §29.10 | the action, parked; the run, once nothing else is left | the run's work inside its scope | the pause limit, 24 hours by default, 1 to 72, from its first parked action | the parked actions expire unrun; a run with nothing else stops as `paused_timeout` | approval | changed: D-PAR-2 |
| K-87 | A plan's sign-in: ChatGPT's redirect, Grok's device code | §30.5 | the person's request | — | Grok's code, 15 minutes; ChatGPT's, none: the person in the browser | the code lapses; the person signs in again | person | — |
| K-88 | A model call whose chosen exit is away, denied or gone | §30.8 | the call | the run's other work | 20 s | `egress_unavailable`, naming the exit; never another way | device | — |
| K-89 | A plan's limit reached: the person chooses | §30.9 | the run's agents on that plan | the run's other agents | none: the person's choice; a run no one attends stops those agents and tells the person | as the person chooses: wait, a local model or a paid one | person | changed: D-PAR-11 (holds only the agents on that plan) |
| K-90 | Waiting for a plan's reset, by the person's choice | §30.9 | the agents on that plan | the run's other agents | the time the company gave | they resume | provider | — |
| K-91 | The reviewer's step review or stuck consult | §31.10, §34.10 | nothing: it runs beside the agent's next step or turn | the agent | the consult's call | its finding as a steer | provider | changed: D-PAR-10 |
| K-92 | The reviewer's delivery consult | §31.10 | the run's end | the run's other agents | the consult's call | the run ends on its checks alone, its result saying the review didn't come | provider | bounded: D-PAR-1 |
| K-93 | A run's outcome checks | §31.7, §34.10 | the run's end | the run's other agents | the checks' own limits: a test command's `timeout_s`, within the run's budget | the run's `check` names what didn't finish | job | changed: D-PAR-10 |
| K-94 | The checks of a merged child branch | §34.8 | nothing: a job | the parent goes on | the checks' own limits | its result as a message | job | new: D-PAR-6 |
| K-95 | `ask_person` in a run the person attends | §33.5, §34.7 | nothing until the agent has nothing else, then the run; the agent, for a model set to ask and wait | the agent's other work; the run's other agents | none by default: its program's question timeout, where set | the recommended choice, "Decided for you" | person | changed: D-PAR-3 |
| K-96 | Plan first: the run stops after its plan, for Go | §33.11 | the run's writes | the person's other runs | none: the person asked for the stop | — | person | — |
### Changes to the current text

Each item names the place in DESIGN-COMPUTE.md, quotes enough of its current words to find them, and gives the new words. Quotes are as of origin/sidecar 03f9d1a4, and each occurs once in the file unless the item says "both places". "Replace" swaps the quoted words for the new ones; "After … add" inserts the new text on the line after the quoted one. The items run in the file's order. §34 and Appendix K themselves are the two subsections above.

#### Front matter and registers

1. **The lead-in to the list of additions.** Replace:

```text
asked for by the owner from 2026-11-23 to 2026-12-05:
```

with:

```text
asked for by the owner from 2026-11-23 to 2026-12-06:
```

2. **Item 1 of that list.** Replace:

```text
whose output is a stream of typed events that apps render as UI components and the CLI renders as terminal text.
```

with:

```text
whose output is a stream of typed events that apps render as UI components and the CLI renders as terminal text. It works in parallel by default: a wait holds only the work that depends on it, and every wait is listed with its deadline and its default (CO-67, §34, Appendix K).
```

3. **Owner statements, the lead-in.** Replace:

```text
and for CO-64 to CO-66 2026-12-05, in the order given.
```

with:

```text
and for CO-64 to CO-66 2026-12-05, and for CO-67 and CO-68 2026-12-06, in the order given.
```

4. **Owner statements, the table.** After the row that starts `| CO-66 | Asked CO-64's and CO-65's questions one at a time`, add:

```text
| CO-67 | "a general principle of our harness is that it should always aim to minimize dependencies and do as much work in parallel without waiting on or blocking other work. Are there ways we can bake that principle into the design?" then, while it was being looked into, "don't be a bottleneck and avoid bottlenecks" and "don't be a blocker and avoid blockers" (2026-12-06) | §34; Appendix K; §2.8, §6.3 to §6.5, §7.2, §7.4 to §7.10, §7.12 to §7.15, §7.17, §15.1, §16.3, §16.4, §18, §19, §20.7, §21.6, §23.11, §24.7, §25.7, §25.9, §25.11, §29, §30.9, §31.4, §31.7, §31.8, §31.10, §33.5, §33.11, §33.12, §33.15, §33.16; Appendices A to I |
| CO-68 | Asked CO-67's questions one at a time: Q-PAR-1 "Queue, as now"; then, while the next questions were being asked: "Can the user choose new session versus queeu in current session? It would be nice to have some kind of auto mode that just does the right thing. We don't want to create a ton a parallel sessions for work that should be sequential"; then, asked how Auto should decide, "Rules, same folder queues (Recommended)", whose option read: "Auto starts a new session only when the run can't collide with the busy one. It must be separate work (not a follow-up in the same thread or program), and either work in a different folder or only read (sent read-only). Everything else queues, and at most 2 extra sessions run per device. The card says which and why, with one tap to switch."; Q-PAR-2 "Ask and keep going (Recommended)"; the scheduled run (Q-PROG-2's change) "Park the action (Recommended)"; the plan's limit (Q-PLAN-5's change) "Only that plan's agents (Recommended)" (2026-12-06) | the questions named; §34.11 (`when_busy`, Auto), §34.7; §7.5, §7.12, §7.15, §15.1, §15.2, §29.10, §29.16, §30.9, §30.16, §33.16; Appendices A, B, D, F, H, I |
```

5. **How to read, Codes.** Replace:

```text
AMP §31, RG §32, INTENT §33.
```

with:

```text
AMP §31, RG §32, INTENT §33, PAR §34.
```

6. **How to read, For the owner.** Replace:

```text
Appendix J lists what this document changes in FEEDBACK-SYSTEM.md;
```

with:

```text
Appendix J lists what this document changes in FEEDBACK-SYSTEM.md; Appendix K lists every wait in the design, with what goes on meanwhile, its deadline and its default;
```

7. **Contents.** After:

```text
- [33. Intent: from what the person asks to what they want](#33-intent-from-what-the-person-asks-to-what-they-want)
```

add:

```text
- [34. Parallel by default: no bottlenecks, no blockers](#34-parallel-by-default-no-bottlenecks-no-blockers)
```

8. **Contents.** After:

```text
- [Appendix J. Amendments to FEEDBACK-SYSTEM.md](#appendix-j-amendments-to-feedback-systemmd)
```

add:

```text
- [Appendix K. The waits register](#appendix-k-the-waits-register)
```

#### §2 and §6

9. **§2.8, the prompt.** Replace:

```text
raises a `ui_request` of kind `disclosure` (§7.6), naming the id and version, and waits until the acknowledgment lands;
```

with:

```text
raises a `ui_request` of kind `disclosure` (§7.6), naming the id and version; the call that needs it is parked until the acknowledgment lands, or, where the agent's own model needs it, that agent waits, the run's other agents going on (§34.6);
```

10. **§2.8, the refusal.** Replace:

```text
a Harness run then stops, its stop reason naming the disclosure, so the person can acknowledge it and resume the run (§7.7, §21.6), but for a message to support, whose refusal fails only its call, the run going on, since support never blocks work (§28.14).
```

with:

```text
in a Harness run only that call then fails, and the run goes on with what doesn't need it, its result naming the disclosure so the person can acknowledge it, as a message to support's refusal always has, since support never blocks work (§28.14, §34.13); an agent whose own model needs it stops, its stop reason naming the disclosure, so the person can acknowledge it and resume the run (§7.7).
```

11. **§6.3, the catalog's fields.** Replace:

```text
and what each amplifier gained the model in its tests (§31.4, §31.8, §31.10),
```

with:

```text
what each amplifier gained the model in its tests (§31.4, §31.8, §31.10), and its p95 first-token time at each provider by prompt-size band, which the probe and the bench measure and the router uses until the device's own calls replace it (§34.9),
```

12. **§6.4, the router.** Replace:

```text
Within one remote model it may move to another instance that passes §5, up to 3 tries, since that is the same model behind the same policy profile.
```

with:

```text
Within one remote model it may move to another instance that passes §5, up to 3 tries, since that is the same model behind the same policy profile, at once on a rate or capacity refusal where another instance is listed. Since CO-67, in a run a person attends, a call with no first token within the model's p95 first-token time, which the router measures from the device's own calls by provider and prompt-size band, is hedged once to another instance, the first answer kept (`hedge`, §34.9). It moves to another provider's entry only where the person named it as an alternate for the model, of the same label, so never silently (§34.9).
```

13. **§6.4, the disclosure check, attended.** Replace:

```text
the run the person is attached to raises the `disclosure` request (§7.6) and waits,
```

with:

```text
the run the person is attached to raises the `disclosure` request (§7.6), and the agent whose call it is waits, the run's other agents going on (§34.6),
```

14. **§6.4, the disclosure check, unattended.** Replace:

```text
any other run gets `disclosure_required`, naming the id, before the broker is asked or a byte leaves the device, and stops,
```

with:

```text
any other run gets `disclosure_required`, naming the id, before the broker is asked or a byte leaves the device, and the agent whose model it is stops, the run's other agents going on (§34.13),
```

15. **§6.5, engines shared by agents.** Replace:

```text
§7.9's eight agents bound agents at work, not concurrent local calls,
```

with:

```text
§7.9's backstop of 32 agents a run bounds agents at work, not concurrent local calls,
```

#### §7

16. **§7.2, the requirements.** After the row that starts `| R-HARN-17 |`, add:

```text
| R-HARN-18 | The Harness works in parallel by default: a wait holds only the work that depends on it, independent work runs at once, no agent, lock, queue or provider stands in front of every step, the person never waits on it, and every wait is visible and bounded | CO-67 |
```

17. **§7.4, the loop's table, the Turn row.** Replace:

```text
| Turn | stream one assistant response; run its tool calls; poll steering; when no calls remain, poll follow-ups |
```

with:

```text
| Turn | stream one assistant response, its R calls starting as their arguments complete (§34.6); run its tool calls; poll steering; when no calls remain, poll follow-ups; parked calls' results, answers to questions, jobs' ends and children's answers arrive between turns, as steers mid-turn and as follow-ups that resume an agent whose turn has ended, never into a response being generated (§34.6 to §34.8) |
```

18. **§7.4, the Tools row.** Replace:

```text
| Tools | parallel by default; a tool marked sequential makes its batch sequential; `tool_execution_start` in call order, ends as tools settle; file writes ordered by a mutation queue |
```

with:

```text
| Tools | parallel by default, except calls whose keys conflict, which run in call order, each tool naming the keys a call touches from its arguments, keys nesting (§34.6); `tool_execution_start` in call order, ends as tools settle; writes ordered by a mutation queue per key; a call still running at its foreground limit becomes a job, and a call that needs the person is parked (§34.6) |
```

19. **§7.4, the Compaction row.** Replace:

```text
the trigger moving to the model's working budget once the bench sets one (§31.6, §31.8) |
```

with:

```text
the trigger moving to the model's working budget once the bench sets one (§31.6, §31.8); from 80% of the trigger the summary is prepared in the background and swapped in at the trigger, the turns since kept word for word, so a run pauses to compact only when a provider refuses a request as too large first (§34.10) |
```

20. **§7.4, the Retry row.** Replace:

```text
| Retry | 3 tries, 2 s base, only on retryable errors (capacity, transport); never to another model (R-INFER-3);
```

with:

```text
| Retry | 3 tries, 2 s base, only on retryable errors (capacity, transport), the router first moving a rate or capacity refusal to another instance of the model, or to an alternate the person named, without backing off (§6.4, §34.9); never to another model (R-INFER-3);
```

21. **§7.4, the Model failure row.** Replace:

```text
the Harness offers "retry", "another model" and "local" as an `ui_request` (7.6), and the person picks;
```

with:

```text
the Harness offers "retry", "another provider of this model", once or always, where the catalog has one the person may use (§34.9), "another model" and "local" as an `ui_request` (7.6), which holds only that agent, and the person picks; in a run no one attends, the agent ends with the error, which its result names;
```

22. **§7.4, the modes' table, the Prompt row.** Replace:

```text
| Prompt | Pi's system message with its tool rules, then the sidecar skill |
```

with:

```text
| Prompt | Pi's system message with its tool rules and §34.12's paragraph on working in parallel, then the sidecar skill |
```

23. **§7.4, the modes' table, the Reminders row.** Replace:

```text
| Reminders | summary reminders (§20.6) and plan reminders (DESIGN-UI.md Q-UI-101) |
```

with:

```text
| Reminders | summary reminders (§20.6), plan reminders (DESIGN-UI.md Q-UI-101) and the batching reminder (§34.12) |
```

24. **§7.4, the meter's example line.** Replace:

```text
[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 23 min
```

with:

```text
[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 23 min | waits 4 min (person 3, provider 1) | parallel 2.4 | hedges 2 ($0.03)
```

25. **§7.4, the meter's bullets.** Replace:

```text
- The line is the Harness's own text, trusted, about 30 tokens.
```

with:

```text
- `waits`, the run's time waiting so far by cause, `parallel`, its work time over its wall time, and `hedges`, the router's hedged calls and their cost, show once they apply (CO-67, §34.12).
- The line is the Harness's own text, trusted, about 30 tokens, and about 50 once `waits`, `parallel` and `hedges` show.
```

26. **§7.5, the tool interface.** Replace:

```text
	Mode() string                   // parallel | sequential
```

with:

```text
	Keys(args []byte) []HarnessKey  // the keys a call touches, and whether it writes each (§34.6)
```

27. **§7.5, after the tool interface.** After:

```text
	Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error)
}
```

add:

```text
type HarnessKey struct {
	Key   string                    // file:<path>, repo:<root>, evs:<path>, conn:<id>, enclave:<name>, agent:<id>,
	                                // screen or workspace:<dir>; keys nest (§34.6)
	Write bool
}
```

28. **§7.5, the `bash` row.** Replace:

```text
a command still running at its limit is stopped and its output so far returned, marked `timed_out`;
```

with:

```text
a command still running at its limit is stopped and its output so far returned, marked `timed_out`; past the foreground limit, 30 s unless the bench sets another, the call becomes a job and the command runs on to its `timeout_s` (§34.6); it reads its workspace when the command is on §34.6's read-only list, writes what it redirects to, pipes into or edits in place where the Harness can tell, and otherwise writes its workspace;
```

29. **§7.5, the `result_read` row.** After the row that starts `` | `result_read(id, from?, lines?)` | ``, add:

```text
| `job_read(id, from?, lines?)`, `job_wait(ids, any or all, timeout)`, `job_stop(id)` | yes | yes | R; R; W | the agent's own jobs (§34.6): a job's output so far, or its result once it ended; a wait for one or all of them, up to the timeout; a stop that keeps the output so far |
```

30. **§7.5, the `ask_person` row.** Replace:

```text
asks the person 1 to 4 questions of 2 to 4 choices, the recommended one first, and waits;
```

with:

```text
asks the person 1 to 4 questions of 2 to 4 choices, the recommended one first, and answers at once, the answer coming as a message, unless the bench set the model to ask and wait; `withdraw` takes back a question the agent has since settled (§34.7);
```

31. **§7.5, the sub-agent tools' row.** Replace:

```text
| `agent_launch`, `agent_prompt`, `agent_wait`, `agent_stop` | yes | yes |
```

with:

```text
| `agent_launch`, `agent_prompt`, `agent_wait(agents, any or all, timeout?)`, `agent_stop` | yes | yes |
```

32. **§7.5, the same row's last cell.** Replace:

```text
| sub-agents (7.9), and any agent of a remote Harness the person may reach (7.10);
```

with:

```text
| sub-agents (7.9), each child's answer reaching its parent as a message when it ends, `agent_wait` waiting for one or all of them (§34.8), and any agent of a remote Harness the person may reach (7.10);
```

33. **§7.5, the `harness_continue` row.** Replace:

```text
| `harness_continue(run, at?, enclave)` | yes | no | W, after the person's confirmation in the app or on `/dev/tty`, never an RPC `ui_response`;
```

with:

```text
| `harness_continue(run, at?, enclave)` | yes | no | W, after the person's confirmation in the app or on `/dev/tty`, never an RPC `ui_response`, the call parked until then (§34.6);
```

34. **§7.5, the attached-session run tools' row.** Replace:

```text
`harness_run(model, task, effort?, on?)`
```

with:

```text
`harness_run(model, task, effort?, on?, when_busy?, dir?, read_only?)`
```

35. **§7.5, the enclave tools' row.** Replace:

```text
and in a tainted run only after the person's confirmation in the app or on `/dev/tty`, never an RPC `ui_response`; none of them stops
```

with:

```text
and in a tainted run only after the person's confirmation in the app or on `/dev/tty`, never an RPC `ui_response`, the call parked until then (§34.6); none of them stops
```

36. **§7.5, the `compute_budget_raise` row.** Replace:

```text
the agent waiting on `approval_pending` (§16.3);
```

with:

```text
the call parked until the person decides (§16.3, §34.6);
```

37. **§7.5, the `connection_request` row.** Replace:

```text
| R; only the person answers, on their own device (§25.5) | asks the person to connect a service or add a feature |
```

with:

```text
| R; only the person answers, on their own device (§25.5) | asks the person to connect a service or add a feature, the call parked until they answer (§34.6) |
```

38. **§7.5, after the tools' table.** Replace:

```text
**The workspace.** Each local agent gets a temp directory:
```

with:

```text
**Every tool** (CO-67) also takes `background: true`, which starts the call as a job, and a call still running at its foreground limit becomes one; a call that needs the person answers `{parked, waiting_on}` at once, and its result comes as a message (§34.6).

**The workspace.** Each local agent gets a temp directory:
```

39. **§7.5, the workspace.** Replace:

```text
It is removed when the run ends;
```

with:

```text
A writer child in a git repository works in a copy of its parent's worktree in its own workspace, and a child with no write tool reads its parent's (§34.8). It is removed when the run ends;
```

40. **§7.6, the `usage` row.** Replace:

```text
| `usage` | sidecar | tokens and the charge for the call; the run's total | the cost meter |
```

with:

```text
| `usage` | sidecar | tokens and the charge for the call; the run's total, its time waiting by cause, its share of time inside tools, its parallelism and its hedges (§34.12) | the cost meter |
```

41. **§7.6, the `question` row.** Replace:

```text
the answer, the person's or "decided for you" (§33.5)
```

with:

```text
the answer, the person's or "decided for you", or its withdrawal, with why (§33.5, §34.7)
```

42. **§7.6, the events' table.** After the row that starts `` | `question`, `question_answered` | sidecar | ``, add:

```text
| `wait` | sidecar | `phase`, start or end; its Appendix K row, its cause (person, approval, job, agent, provider, store, session, device, key), what it waits on in words with its ids, what it holds (call, agent, run, session), its deadline and default; at its end, how it ended, done, at its deadline or canceled, and how long it took (§34.5) | the run's card names each wait and how long it has waited; the busy dot shows Waiting only when every agent of the run waits (DESIGN-UI.md UI-28) |
| `job_start`, `job_update`, `job_end` | sidecar | a call that became a job, or started as one with `background`: its call id, tool and why; its output so far, at most one update every 5 s; its result, stop reason and time (§34.6) | the tool card stays open as a job, with its output so far and Stop |
| `call_parked`, `call_resumed` | sidecar | a parked call: its call id, its tool, and what it waits on, an approval, a confirmation, a disclosure or a request; then how it was decided, and whether it ran, went back to the person because its effect changed, was refused at its check, was denied or expired (§34.6) | the tool card shows what it waits on beside the approval's or request's own card, then its result |
```

43. **§7.8, O tools.** Replace:

```text
the agent waits on `approval_pending` until a person decides on an approval-capable device, as any O call does.
```

with:

```text
the call is parked (§34.6): it answers at once, and the agent goes on with work that doesn't need it, while `approval_pending` reaches the person's approval-capable devices as any O call's does; once a person approves on one, the Harness rebuilds the call, sends it back to the person as a new approval if its effect has changed since, and otherwise runs it, checked at that moment; the result, or the denial, comes as a message.
```

44. **§7.8, Automatic approvals.** Replace:

```text
otherwise, and for every approval that exists for another reason, a person decides as above (§27.4).
```

with:

```text
otherwise, and for every approval that exists for another reason, a person decides as above (§27.4). It decides a batch's O calls together, beside the batch's R calls, and a call it leaves to the person is parked (§34.10).
```

45. **§7.9, the launch.** Replace:

```text
`agent_launch(name, model, instructions, tools?, where?, budget?)` starts a child agent:
```

with:

```text
`agent_launch(name, model, instructions, tools?, where?, budget?, intent?, paths?, workspace?, hedge?)` starts a child agent:
```

46. **§7.9, the launch's disclosure.** Replace:

```text
raises the `disclosure` request in the launching run when the person is attached to it,
```

with:

```text
parks the launch (§34.6) while the `disclosure` request waits in the launching run when the person is attached to it,
```

47. **§7.9, waiting for a child.** Replace:

```text
`agent_prompt` sends it a prompt or steers it, `agent_wait` blocks the parent until the child settles and returns its last message, and `agent_stop` aborts it.
```

with:

```text
`agent_prompt` sends it a prompt or steers it; when the child ends, its last message reaches the parent as a message, a steer mid-turn or a follow-up that wakes it, so the parent goes on meanwhile; `agent_wait(agents, any|all, timeout?)` waits for one or all of them, for a parent with nothing else to do; and `agent_stop` aborts it (§34.8). The launch carries what the child needs: `intent`, the parent's intent fields (§33.6), `paths`, `answer_schema` (below), `workspace` and `hedge` (§34.9); children whose `paths` touch the same files or modules are told of each other. A writer child in a git repository works on its own branch in a copy of its parent's worktree, which the parent merges, the Harness checking the merged result, unless `workspace: shared` (§34.8). A child's questions, approvals and requests go to the person, labeled with the child, never through its parent.
```

48. **§7.9, the limits.** Replace:

```text
Limits: 8 concurrent agents in a local Harness, 4 levels deep;
```

with:

```text
Limits: 4 levels deep, since depth guards against recursion; no fixed width, the run's budget and the providers' limits bounding how many run at once, with a backstop of 32 agents at work a run, a launch past which waits through the wait helper, cause `agent`, and starts as one ends, never refused (§34.8, Q-PAR-9);
```

49. **§7.9, a child's answer.** Replace:

```text
and a child's answer (`agent_wait`'s result, its thread reply) taints the parent
```

with:

```text
and a child's answer (its message to the parent, `agent_wait`'s result, its thread reply) taints the parent
```

50. **§7.9, readers.** Replace:

```text
A child launched with one is a reader: `agent_wait` returns only its answer, checked by the Harness against the schema, and refuses one that doesn't fit.
```

with:

```text
A child launched with one is a reader: its message to the parent, and `agent_wait`, carry only its answer, checked by the Harness against the schema, refusing one that doesn't fit (§34.8).
```

51. **§7.10, the tools' table.** Replace:

```text
| `agent_wait(agent, timeout?)` | R; the answer of a remote agent, or of a tainted local child, is untrusted and taints the run | returns when the agent settles, with its last message, or when it replies in the thread, whichever comes first |
```

with:

```text
| `agent_wait(agents, any or all, timeout?)` | R; the answer of a remote agent, or of a tainted local child, is untrusted and taints the run | returns when one or all of the agents settle, each with its last message, or reply in the thread, whichever comes first, and at the timeout, 10 minutes unless set, with those so far; a remote child's answer also reaches its parent as a message unasked, as a local child's does (§34.8) |
```

52. **§7.12, the lifecycle's `request` and `queued`.** Replace:

```text
request  {"op":"request", "model", "effort", "task" (markdown, at most 32 KiB), "offer", "refs"?}: §7.10's prompt
queued   the session is busy, a turn in progress or a run ahead of it: its device and label and the run's place;
```

with:

```text
request  {"op":"request", "model", "effort", "task" (markdown, at most 32 KiB), "offer", "refs"?, "when_busy"?,
         "dir"?, "read_only"?}: §7.10's prompt; when_busy is auto, new_session or queue, auto by default; dir is
         the folder the run works in, the session's own by default; read_only sends it in the harness's
         read-only mode where it has one (§34.11)
queued   the session is busy, a turn in progress or a run ahead of it, and the run starts no new session
         (§34.11): its device and label, the run's place, and why it queued;
```

53. **§7.12, the lifecycle's `started`.** Replace:

```text
started  delivered into the open session, naming the path that took it (Delivery, below)
```

with:

```text
started  delivered into the open session, or, where it was busy and its sender or Auto chose one, into a new
         session of the same harness (§34.11), naming the path that took it and why (Delivery, below)
```

54. **§7.12, a run that arrives while the session is busy.** Replace:

```text
A run arriving while the person is using the session waits until it is idle, as the owner decided (Q-HARN-18): "The run queues and starts when the session finishes its current work." The asker sees it waiting, with the device and session named, and may withdraw it at any time before it starts.
```

with:

```text
A run arriving while the person is using the session goes as its sender picks, `when_busy` (§34.11, Q-PAR-1; CO-68): New session, Queue, or Auto, the default, which starts a new session only for separate work, not a follow-up of the session's current work, that works in another folder or is sent read-only. At most 2 extra sessions that sidecar started run at a time per device, and a new session starts only where the harness documents a way. A run that queues waits until the session is idle, as the owner decided (Q-HARN-18): "The run queues and starts when the session finishes its current work." The card says which and why, with one tap to switch; a queued run shows waiting, with the device and session named, and may be withdrawn at any time before it starts.
```

55. **§7.13, alternatives.** Replace:

```text
| not the open session the owner chose (Q-HARN-16); a second session on the person's plan | rejected |
```

with:

```text
| not the open session the owner chose (Q-HARN-16); a second session on the person's plan | rejected as the way runs arrive; since CO-68, used for a run that arrives while its session is busy, where its sender or Auto picks it and the harness documents it (§34.11, Q-PAR-1) |
```

56. **§7.14, D-HARN-24.** Replace:

```text
**D-HARN-24 (proposed).** A run that arrives while its session is busy waits until it is idle: one run at a time a session, at most 8 waiting.
```

with:

```text
**D-HARN-24 (proposed).** A run that arrives while its session is busy goes as its sender's `when_busy` picks, Auto by default, starting in a new session of the same harness only where the harness documents a way (D-PAR-11), and otherwise waits until it is idle: one run at a time a session, at most 8 waiting.
```

57. **§7.14, D-HARN-24's reason.** Replace:

```text
*Why:* CO-52's "Wait until idle" (Q-HARN-18).
```

with:

```text
*Why:* CO-52's "Wait until idle" (Q-HARN-18), as CO-68 changes it (Q-PAR-1).
```

58. **§7.15, Q-HARN-16.** Replace:

```text
Its models are offered only while that session is open." *Decider:* owner, decided (CO-52).
```

with:

```text
Its models are offered only while that session is open." Since CO-68, a run that arrives while that session is busy runs in a new session of the same harness where its sender, or Auto, starts one, and otherwise still joins it (Q-PAR-1, Appendix H). *Decider:* owner, decided (CO-52).
```

59. **§7.15, Q-HARN-18.** Replace:

```text
and you can withdraw it at any time." *Decider:* owner, decided (CO-52).
```

with:

```text
and you can withdraw it at any time." Since CO-68 the run queues as decided unless its sender, or Auto for separate work in another folder or sent read-only, starts it in a new session where the harness documents a way (Q-PAR-1, Appendix H). *Decider:* owner, decided (CO-52).
```

60. **§7.17, phasing.** After:

```text
The console (CO-61 to CO-63) comes with the loop in M11, replacing the line renderer as `ur harness`'s default, which `--plain` keeps.
```

add:

```text

Parallel by default (CO-67) comes in the second pass, after M11 to M16, in §34.19's three steps.
```

#### §15, §16, §18 and §19

61. **§15.1, `ur run`.** Replace:

```text
| `ur run --model "<model as said>" [--effort <e>] [--on <device or project>] "<task>"` |
```

with:

```text
| `ur run --model "<model as said>" [--effort <e>] [--on <device or project>] [--when-busy auto\|new\|queue] [--dir <path>] [--read-only] "<task>"` |
```

62. **§15.1, `ur models set`.** Replace:

```text
[--harness <h> --tier <t> <name>]` | the person's `models` key (§16.4): the default model, TEE-only, sign-in mail's withholding (§23.4), the models and providers allowed and each harness's tiers;
```

with:

```text
[--harness <h> --tier <t> <name>] [--alternate <model>=<entry>[,<entry>…]]` | the person's `models` key (§16.4): the default model, TEE-only, sign-in mail's withholding (§23.4), the models and providers allowed, each harness's tiers, and each model's alternates (§34.9);
```

63. **§15.2, `harness_run`.** Replace:

```text
a run on an attached session's model, the model as said and `on` a device or project (§6.4);
```

with:

```text
a run on an attached session's model, the model as said and `on` a device or project (§6.4), and for a busy session `when_busy`, `dir` and `read_only` (§34.11);
```

64. **§16.3, after the kinds' table.** Replace:

```text
**The actions' fields** (DESIGN §16.8).
```

with:

```text
**While a kind waits** (CO-67). In the Harness, a call that files any of these kinds is parked while it waits (§34.6): it answers at once, and once the person, or the classifier first where it decides, has approved, the call is rebuilt and compared with what was approved, a changed effect going back to the person as a new approval, and otherwise runs, checked at that moment; its result, or the denial, arrives as a message. DESIGN's `Authorize` already answers pending (DESIGN §5.4), and MCP's callers keep its `approval_pending:<id>`. A scheduled run's paused action is parked the same way (§29.10).

**The actions' fields** (DESIGN §16.8).
```

65. **§16.4, the `models` key.** After:

```text
  "egress": {"default": "auto", "chatgpt": "device", "grok": "device"},
```

add:

```text
  "alternates": {"saygm-<model>-high": ["engy-<model>-high"]},
```

66. **§16.4, after the `models` key's paragraph.** Replace:

```text
**Plans and exits** (CO-54, CO-55).
```

with:

```text
**Alternates** (CO-67). `alternates` names, for a model, other providers' entries of the same model that the router may send its calls to when its provider refuses for rate or capacity, or that a hedge may use (§34.9): each of the same label, passing the floor, the provider list and `allow`, its disclosure acknowledged. Only the person's own act writes it, as it writes the rest of the key.

**Plans and exits** (CO-54, CO-55).
```

67. **§18, the Intent row.** Replace:

```text
| Intent | `ask_person` waiting as on an approval and answered from any of the person's devices,
```

with:

```text
| Intent | `ask_person` answering at once, its answer arriving as a message, or waiting as on an approval where the bench set the model to (§34.7), and answered from any of the person's devices,
```

68. **§18, the table.** After the row that starts `| The console | each key's one meaning in every state`, add:

```text
| Parallel by default (CO-67) | INTEGRATION.md's PAR-1 to PAR-17: a parked call that runs once, checked again, only after its approval, its result or denial arriving as a message while the batch's other calls and the next turn run, and one whose target a later call changed going back to the person as a new approval; `ask_person` answering at once and its answer arriving as a steer, a withdrawn question's card closing, and waiting where the bench set the model to; keys ordering only calls whose keys conflict, nested ones included, a read-only `bash` command running beside reads and a redirecting one writing; an R call starting before `message_end`, a W call after it, and a cut response failing every call; a call past the foreground limit becoming a job whose end arrives as a message, and a ninth job queued; children's answers arriving without `agent_wait`, `agent_wait(any)` returning the first, a child's question reaching the person; two writer children on their own branches, merged by the parent and the merged tree checked; a plan's independent steps at once, a failed step stopping only those that need it; a 429 moving to another instance or a named alternate, never another model, and a slow first token hedged once in an attended run and never in an unattended one; compaction ahead; turns going on with the store unreachable; the person never blocked, in the console and the apps; `wait` start and end for each of Appendix K's rows, the code's waits agreeing with the register and a wait outside the helper failing the check; search down failing only `web_search`; the bench's wall time, waits and parallelism, its paired runs with the results the model sees on and off, and its settings in the catalog; the reviewer beside each step, a finding arriving as a steer while the next step runs, the run's end waiting for the review, and the checks at once |
```

69. **§18.1, score and cost.** Replace:

```text
Results are also given by task size, and the record keeps each run's turns and time and the per-call rates §31.4 lists.
```

with:

```text
Results are also given by task size, and the record keeps each run's turns and time and the per-call rates §31.4 lists. Since CO-67 the bench also reports each task's wall time, its critical path, its time waiting by cause, its share of time inside tools and its parallelism (§34.12).
```

70. **§19.1, after the rg and intent paragraph.** After the paragraph that starts `**rg and intent** (CO-64, CO-65). M11 adds`, add:

```text

**Parallel by default** (CO-67). In the second pass, after M11 to M16 have landed, in three steps (§34.19): with the loop, the wait helper and Appendix K's check, parked calls with their effect check, asking and going on, keys and early start, jobs, children's answers as messages, the backstop on launches, wait events and the meter's figures, the guided paragraph and reminder, and the sender's choice for a busy attached session, with Auto and its new sessions; then, on M12a's, M12b's and M13a's parts, own workspaces for writer children with the merged check, plans and programs as graphs, compaction ahead, alternates, failover and hedging, the reviewer beside each step, the classifier's batches and the record off the path on every plan; then, with the bench, its new reports, its paired runs with the results the model sees on and off, and its settings. Its exit adds INTEGRATION.md's PAR-1 to PAR-17 passing.
```

71. **§19.4, after the rg and intent effort.** After the paragraph that starts `` `rg` and the intent amplifiers (CO-64 to CO-66) add about ``, add:

```text

Parallel by default (CO-67) adds about 7.75 to 11.25 engineer-months by inference, in the second pass, all of it track H's and none of it waiting on another company: the wait helper, Appendix K's check and its vet analyzer 0.5-0.75; parked calls with their effect check 0.75-1; asking and going on, with withdrawal, 0.25; keys and early start 0.5-0.75; jobs 0.75-1; children's answers as messages, `agent_wait`'s new form, the launch's fields and the backstop on launches 0.5-0.75; own workspaces with the merged check 0.5-0.75; plans and programs as graphs 0.75-1; compaction ahead 0.25-0.5; alternates, failover and hedging with the device's first-token times 0.5-0.75; the reviewer beside each step, the checks at once and the classifier's batches 0.25-0.5; the record off the path on every plan 0.25; the choice for a busy attached session, Auto's rules and the new sessions on four harnesses' paths with their conformance runs, 0.75-1.25; wait events, the meter's figures and the cards in the apps and the console 0.75-1; the bench's reports, paired runs and settings 0.25-0.5; and the guided paragraph and reminder 0.25. So the whole, with the second pass's CO-67, is about 127.25 to 178.
```

#### §20 to §25

72. **§20.7, where agents wait.** Replace:

```text
§7.9's eight concurrent agents count agents at work, a woken one past them waiting its turn.
```

with:

```text
§7.9's backstop of 32 agents a run counts agents at work, a woken one past it waiting its turn (§34.8).
```

73. **§21.6, a personal-data match.** Replace:

```text
a personal-data match first becomes a `confirm` request showing the query and what matched, and the search leaves if the person confirms,
```

with:

```text
a personal-data match first becomes a `confirm` request showing the query and what matched, the call parked meanwhile (§34.6), and the search leaves if the person confirms,
```

74. **§21.6, the disclosure, attended.** Replace:

```text
and its tool call waits for the answer, as on an approval:
```

with:

```text
and its tool call is parked until the answer (§34.6):
```

75. **§21.6, the disclosure, unattended.** Replace:

```text
- **A run with no person attached** gets the error at once and stops, its stop reason naming the disclosure, so the person sees why and can acknowledge it and resume the run (§7.7).
```

with:

```text
- **A run with no person attached** gets the error at once, and only that call fails: the run goes on with what doesn't need search, its result naming the disclosure, so the person sees why and can acknowledge it (§34.13).
```

76. **§23.11, errors.** Replace:

```text
| `approval_pending` | an O write waits | to wait on the approval (`ur://approval/{id}`) |
```

with:

```text
| `parked`, `approval_pending` | an O write waits for the person: parked in the Harness (§34.6), pending through MCP | in the Harness, to go on with what doesn't need it, the result coming as a message; through MCP, to wait on the approval (`ur://approval/{id}`) |
```

77. **§24.7, `harness_continue`.** Replace:

```text
an agent's `harness_continue` waits for that confirmation, never an RPC `ui_response`,
```

with:

```text
an agent's `harness_continue` is parked until that confirmation (§34.6), never an RPC `ui_response`,
```

78. **§25.7, Use on this device.** Replace:

```text
raise a `ui_request` of kind `connect` naming the connection in a run the person is attached to, waiting up to 10 minutes as `connection_request` does (25.9),
```

with:

```text
raise a `ui_request` of kind `connect` naming the connection in a run the person is attached to, the call parked as `connection_request` is (25.9, §34.6),
```

79. **§25.9, `connection_request`.** Replace:

```text
while a person is attached, waits up to 10 minutes for the answer, else answers `pending` and leaves the card in the bot tab; answers `connected` with the label, `declined` or `disclosure_required`;
```

with:

```text
answers at once, parked (§34.6), and leaves the card in the bot tab; the answer, `connected` with the label, `declined` or `disclosure_required`, comes as a message, and the request expires after 24 hours;
```

80. **§25.11, errors.** Replace:

```text
| `approval_pending`, `declined` | a kind-26 call waits; the person denied it | to wait (`ur://approval/{id}`), or not to ask again |
```

with:

```text
| `parked`, `approval_pending`, `declined` | a kind-26 call waits for the person, parked in the Harness (§34.6) and pending through MCP; the person denied it | in the Harness to go on, its result coming as a message, and through MCP to wait (`ur://approval/{id}`); or not to ask again |
```

#### §29 and §30

81. **§29.1, in short.** Replace:

```text
any step outside it or after untrusted input pausing the run until the person decides (29.10)
```

with:

```text
any step outside it or after untrusted input pausing until the person decides, the rest of the run going on (29.10)
```

82. **§29.2, R-PROG-9.** Replace:

```text
| R-PROG-9 | A scheduled run proceeds inside what the person approved ahead; anything outside it, and any outward action after untrusted input, pauses the run and notifies the person | CO-51; I-8, I-9 |
```

with:

```text
| R-PROG-9 | A scheduled run proceeds inside what the person approved ahead; anything outside it, and any outward action after untrusted input, pauses until the person decides and notifies them, the rest of the run going on with what doesn't need it | CO-51; I-8, I-9; CO-67, CO-68 |
```

83. **§29.4, the program.** Replace:

```text
	Inputs      []ProgramInput // what a run asks for: a goal, a file, a date
```

with:

```text
	Inputs      []ProgramInput // what a run asks for: a goal, a file, a date
	Steps       []ProgramStep  // the plan's graph, so a re-run fans out the same way (§34.8)
```

84. **§29.4, after `ProgramInput`.** Replace:

```text
	Name, Kind, Prompt string // Kind "text" | "file" | "date"; Prompt what the person is asked
}
```

with:

```text
	Name, Kind, Prompt string // Kind "text" | "file" | "date"; Prompt what the person is asked
}
type ProgramStep struct {
	Id, Title string
	After     []string // the steps it needs
	Makes     []string // what it produces: files, refs, an answer
	Agent     string   // the agent that runs it as a child; empty for the entry agent's own step
}
```

85. **§29.4, runs.** Replace:

```text
Run again starts a new run from the manifest, never from the history.
```

with:

```text
Run again starts a new run from the manifest, never from the history; where the manifest keeps the plan's graph, each step whose needs are met launches at once (§34.8).
```

86. **§29.8, the `.agentx` format.** After:

```text
  graph.json             {"nodes": [agent], "edges": [{"from", "to", "kind", "seen"}]}
```

add:

```text
  plan.json              optional: the plan's graph, {"steps": [{"id", "title", "after", "makes", "agent"}]} (§34.8)
```

87. **§29.10, a scheduled run.** Replace:

```text
Anything else pauses the run (CO-51):
```

with:

```text
Anything else pauses (CO-51):
```

88. **§29.10, the pause.** Replace:

```text
A pause files the action's approval as any call does, which reaches the person's approval-capable devices (DESIGN §16.6), and the run waits on `approval_pending` up to the pause limit, 24 hours by default, settable from 1 to 72, then stops as `paused_timeout`, recorded.
```

with:

```text
A pause parks the action (§34.6): it files the action's approval as any call does, which reaches the person's approval-capable devices (DESIGN §16.6), and the run goes on with what doesn't need it. The pause limit, 24 hours by default, settable from 1 to 72, counts from the run's first parked action: at it the parked actions expire unrun, and a run with nothing else left stops as `paused_timeout`, recorded.
```

89. **§29.15 and Appendix A, D-PROG-7** (both places). Replace:

```text
and anything outside it, any action a person decides for another reason and any outward action after untrusted input pause it until the person decides or the pause limit stops it;
```

with:

```text
and anything outside it, any action a person decides for another reason and any outward action after untrusted input are parked until the person decides or the pause limit expires them, the run going on with what doesn't need them (§34.6);
```

90. **§29.16, Q-PROG-2.** Replace:

```text
"Approve ahead, pause otherwise (Recommended)". *Decider:* owner.
```

with:

```text
"Approve ahead, pause otherwise (Recommended)". Since CO-67, as the owner approved (CO-68: "Park the action (Recommended)"), the action pauses, parked, and the rest of the run goes on (§29.10, Appendix H). *Decider:* owner.
```

91. **§30.9, a plan's limit.** Replace:

```text
The run stops with a `plan_limit` event and the person is asked:
```

with:

```text
The run's agents on that plan stop with a `plan_limit` event, its other agents going on (§34.5), and the person is asked:
```

92. **§30.16, Q-PLAN-5.** Replace:

```text
Nothing is charged unless you pick it." *Decider:* owner.
```

with:

```text
Nothing is charged unless you pick it." Since CO-67, as the owner approved (CO-68: "Only that plan's agents (Recommended)"), only the run's agents on that plan pause, and its other agents go on (§30.9, Appendix H). *Decider:* owner.
```

#### §31 and §33

93. **§31.4, what the bench reports.** Replace:

```text
A provider that changes its serving (a new quantization, a new parser) is measured again.
```

with:

```text
A provider that changes its serving (a new quantization, a new parser) is measured again. Since CO-67 the bench also reports each task's wall time, its critical path, its time waiting by cause, its share of time inside tools and its parallelism, beside score and cost, and runs each model with the results it sees later, parked results, answers, jobs and children's answers, on and off, paired (§34.12).
```

94. **§31.4, the probe.** Replace:

```text
and that a parallel batch and a long argument come back whole.
```

with:

```text
and that a parallel batch and a long argument come back whole; it also records the model's first-token times at that provider by effort and prompt-size band, the catalog's p95 until a device's own calls replace it (§34.9).
```

95. **§31.7, outcome checks.** Replace:

```text
Before a run ends, when its agent replies without calling a tool, the Harness checks the result where it can (Q-AMP-2):
```

with:

```text
Before a run ends, when its agent replies without calling a tool, the Harness checks the result where it can, its checks starting at once, each beside the others, and a merged child's branch is checked as it is merged (Q-AMP-2, §34.8, §34.10):
```

96. **§31.8, the settings.** After:

```text
- **Intent.** Whether the plan's intent fields are required before a write, the question cap, and the situation note (§33.12).
```

add:

```text
- **Parallel** (§34). Whether the results the model sees later, parked results, answers, jobs and children's answers, stay on, which they are unless they cost the model more than Q-AMP-1's 3 points; whether it asks and goes on or asks and waits (§34.7); the foreground limit before a call becomes a job (§34.6); whether guided mode's batching reminder runs (§34.12); and whether a paired reviewer reviews each step (§34.10).
```

97. **§31.10, when the reviewer is consulted.** Replace:

```text
- **When.** The Harness consults it when the agent is stuck, at a loop, a failed check or no progress, and before the agent delivers, when it reviews the result against the task.
```

with:

```text
- **When.** Where the agent keeps a plan, it reviews each finished step beside the next one; the Harness consults it when the agent is stuck, at a loop, a failed check or no progress, beside the agent's next turn; and before the agent delivers, when it reviews the result against the task with the checks' results, the run's end waiting for it. A finding beside the agent arrives as a steer (§34.10).
```

98. **§33.5, the tool's waits row.** Replace:

```text
waits     the run waits as on an approval: Waiting on the busy dot, counted in Needs you (DESIGN-UI.md); any of
          the person's devices that shows the run may answer, approval-capable or not, since an answer approves
          nothing
```

with:

```text
goes on   the call answers at once, {asked: <id>}, and the agent goes on with what the answer won't change, the
          answer arriving as a steer, or as a follow-up that resumes the run once nothing else is left, when
          the run shows Waiting, counted in Needs you (DESIGN-UI.md); a model the bench set to ask and wait
          waits as on an approval (§34.7); any of the person's devices that shows the run may answer,
          approval-capable or not, since an answer approves nothing
withdraw  ask_person(withdraw: <id>, why) takes back a question the agent has since settled itself; the card
          closes as "Withdrawn: <why>", and the record keeps the question and why (§34.7)
```

99. **§33.11, plan first.** Replace:

```text
then stop at a card: the plan with its intent fields, and Go, Steer and Stop. Go lets the run write;
```

with:

```text
then stop at a card: the plan with its intent fields and its steps as a graph, the lanes that will run at once and the critical path (§34.8), and Go, Steer and Stop. Go lets the run write, its steps whose needs are met starting at once;
```

100. **§33.12, what the bench sets.** Replace:

```text
whether the plan's intent fields are required, the question cap, and the situation note.
```

with:

```text
whether the plan's intent fields are required, the question cap, the situation note, and whether the model asks and goes on or asks and waits (§34.7).
```

101. **§33.15 and Appendix A, D-INTENT-1** (both places). Replace:

```text
`ask_person` asks up to 4 questions with choices, the recommended one first, and the run waits;
```

with:

```text
`ask_person` asks up to 4 questions with choices, the recommended one first, and the agent goes on with what the answer won't change (§34.7);
```

102. **§33.16, Q-INTENT-1.** Replace:

```text
the recommended choice keeps scheduled programs moving while saying what was decided for the person. *Decider:* owner.
```

with:

```text
the recommended choice keeps scheduled programs moving while saying what was decided for the person. Since CO-67, as the owner decided (CO-68: "Ask and keep going (Recommended)"), the agent asks and goes on (Q-PAR-2, Appendix H). *Decider:* owner.
```

#### Appendices A to K

103. **Appendix A, the count.** Replace:

```text
Every D- item, 303 in all, all proposed;
```

with:

```text
Every D- item, 341 in all, all proposed;
```

104. **Appendix A, D-HARN-24.** Replace:

```text
| D-HARN-24 | §7 | A run that arrives while its session is busy waits until it is idle:
```

with:

```text
| D-HARN-24 | §7 | A run that arrives while its session is busy starts in a new session of the same harness in the same directory where the harness documents a way (D-PAR-11), and otherwise waits until it is idle:
```

105. **Appendix A, after D-INTENT-8.** After the row that starts `| D-INTENT-8 | §33 |`, add:

```text
| D-PAR-1 | §34 | Every wait in the Harness goes through one helper that names its cause, what it waits on and what it holds, emits `wait`, enforces its deadline and runs its default; Appendix K lists every wait, and a test fails where the code and the register disagree. |
| D-PAR-2 | §34 | A call that needs the person is parked: it answers at once and holds no key; once the person approves, the Harness rebuilds the call, sends a changed effect back to them as a new approval, and otherwise runs it, checked at that moment; its result, the denial or the expiry comes as a message; nothing runs before its approval. |
| D-PAR-3 | §34 | `ask_person` in an attended run answers at once, and the answer arrives as a steer or a follow-up; an agent may withdraw a question it settled itself; a run no one attends keeps §33.5's rules; the bench may set a model to ask and wait. |
| D-PAR-4 | §34 | Calls are ordered by the keys they touch, which each tool names from a call's arguments, a command that redirects, pipes into a writer or edits in place writing what it names, and keys nesting; a batch runs at once but for calls whose keys conflict; the mutation queue is per key; an R call starts as its arguments complete in the stream. |
| D-PAR-5 | §34 | A call still running at its foreground limit, 30 s unless the bench sets another, becomes a job, its end arriving as a message; `background: true`, `job_read`, `job_wait` and `job_stop`; 8 jobs at once per agent, the rest queued. |
| D-PAR-6 | §34 | A child's answer reaches its parent as a message; `agent_wait(agents, any or all, timeout?)` for a parent with nothing else to do; a launch carries what the child needs, siblings whose paths overlap told of each other; a writer child works on its own branch, merged by the parent and checked merged; a child's questions go to the person; depth 4, and a backstop of 32 agents a run. |
| D-PAR-7 | §34 | A plan's steps name what they need and make, and a step may carry a launch; the Harness launches each step whose needs are met at once, a failed step stopping only those that need it; a program keeps its plan's graph. |
| D-PAR-8 | §34 | Failover always on, to another instance on a refusal, and to another provider only as an alternate the person named, of the same label; with `hedge: auto`, one hedge at the p95 first-token time in attended runs and none in unattended ones; never another model; each hedge on the meter. |
| D-PAR-9 | §34 | From 80% of the compaction trigger the summary is prepared in the background and swapped in at the trigger; a run pauses to compact only when a provider refuses a request as too large first. |
| D-PAR-10 | §34 | The reviewer reviews each step and consults when stuck beside the agent, its findings arriving as steers, and its delivery consult stays before the run's end; checks start at once; a turn never waits for the store; the classifier decides a batch's O calls together. |
| D-PAR-11 | §34 | The person is never made to wait on the Harness, and a `ui_request` holds only its agent; a run for a busy attached session goes as its sender's `when_busy` picks, Auto by default, which starts a new session only for separate work in another folder or sent read-only, at most 2 extra a device and only where the harness documents a way; everything else queues, the card saying why. |
| D-PAR-12 | §34 | Waiting shows only when every agent waits; the meter adds waits, parallelism and hedges; the results the model sees later are on by default, the bench turning them off for a model they cost more than 3 points; the bench reports wall time, the critical path, waits and parallelism, and sets the section's settings per model. |
| D-PAR-13 | §34 | The guided prompt and the tool descriptions teach working in parallel and never polling; a guardrail notices single independent calls in a row, and a guided reminder suggests batching. |
| D-PAR-14 | §34 | A missing optional service, or an unacknowledged disclosure, fails only the calls that need it, naming it; the Harness's tools are bundled, so no run waits on an install. |
```

106. **Appendix B, the count.** Replace:

```text
Every Q- item, 258 in all, each answered (CO-14).
```

with:

```text
Every Q- item, 292 in all, each answered (CO-14).
```

107. **Appendix B, Q-HARN-16.** Replace:

```text
Its models are offered only while that session is open." | owner, decided (CO-52) |
```

with:

```text
Its models are offered only while that session is open." Since CO-68, a run for a busy session runs in a new one where its sender or Auto starts one (Q-PAR-1). | owner, decided (CO-52) |
```

108. **Appendix B, Q-HARN-18.** Replace:

```text
and you can withdraw it at any time." | owner, decided (CO-52) |
```

with:

```text
and you can withdraw it at any time." Since CO-68 the run queues unless its sender, or Auto, starts it in a new session (Q-PAR-1). | owner, decided (CO-52) |
```

109. **Appendix B, Q-PROG-2.** Replace:

```text
"Approve ahead, pause otherwise (Recommended)". | owner |
```

with:

```text
"Approve ahead, pause otherwise (Recommended)"; since CO-67 the action pauses, parked, and the rest of the run goes on, which the owner approved (CO-68: "Park the action (Recommended)"; Appendix H). | owner |
```

110. **Appendix B, Q-PLAN-5.** Replace:

```text
"Stop and ask (Recommended)". | owner, decided (CO-54) |
```

with:

```text
"Stop and ask (Recommended)"; since CO-67 only the run's agents on that plan pause, which the owner approved (CO-68: "Only that plan's agents (Recommended)"; Appendix H). | owner, decided (CO-54) |
```

111. **Appendix B, Q-INTENT-1.** Replace:

```text
`ask_person` in every mode, the run waiting;
```

with:

```text
`ask_person` in every mode, the run waiting, which CO-67 turns to asking and going on, as the owner decided (Q-PAR-2, CO-68);
```

112. **Appendix B, after Q-INTENT-7.** After the row that starts `| Q-INTENT-7 | §33 |`, add:

```text
| Q-PAR-1 | §34 | A run is sent to an attached session that is busy. Start a new session, or queue? | (c), decided by the owner (CO-68): the sender picks, `when_busy: auto \| new_session \| queue`, Auto by default: a new session only for separate work in another folder or sent read-only, at most 2 extra a device and only where the harness documents a way, everything else queued; the card says which and why, with one tap to switch; changes Q-HARN-18 and Q-HARN-16 only for runs started in a new session. | owner, decided (CO-68) |
| Q-PAR-2 | §34 | Should `ask_person` stop an attended run? | (a), decided by the owner (CO-68): "Ask and keep going (Recommended)": the agent asks and goes on, able to withdraw a question it settles, the bench setting a model back to waiting where its intent tasks show the need; changes Q-INTENT-1's "the run waiting". | owner, decided (CO-68) |
| Q-PAR-3 | §34 | Hedged model calls? | (a): failover on everywhere; in attended runs one hedge per call at the model's p95 first-token time, to another instance or a named alternate; none in runs no one attends; each hedge on the meter. | peer review |
| Q-PAR-4 | §34 | Own workspaces for writer children by default? | (a): yes in a git repository, a copy of the parent's worktree on the child's own branch, merged by the parent and checked merged, siblings with overlapping paths told of each other; readers share; `workspace: shared` opts out. | peer review |
| Q-PAR-5 | §34 | The foreground limit before a call becomes a job? | (a): 30 s, the bench setting it per model; any call may start as a job. | peer review |
| Q-PAR-6 | §34 | How many jobs at once per agent? | (a): 8, the rest queued and shown; an enclave's shape may raise it. | peer review |
| Q-PAR-7 | §34 | The reviewer: beside or in front? | (a): beside each step and when stuck, its findings as steers, within its cap; its delivery consult before the run's end; it gates no outward action. | peer review |
| Q-PAR-8 | §34 | What happens to parked calls when the run ends? | (a): they stay parked; an approval runs the call and resumes the run; they expire with their approval request, or after 24 hours. | peer review |
| Q-PAR-9 | §34 | How many agents may a run have at once? | (a): 4 levels deep; no fixed width, the budget and the providers' limits bounding it; a backstop of 32 agents a run, a launch past it waiting with cause `agent`. | peer review |
```

113. **Appendix C, after Situation note.** After the row that starts `| Situation note |`, add:

```text
| Alternate (a model's) | another provider's entry of the same model, of the same label, that the person named in advance for the router to use when the model's provider refuses, or for a hedge (§34.9) |
| Critical path | the longest chain of a run's work, or a plan's steps, that had to happen in order: the shortest the run could take however much ran at once (§34.8, §34.12) |
| Early start | an R call starting as soon as its arguments are complete in the stream, before the response that carries it ends (§34.6) |
| Foreground limit | how long a call may hold its turn before it becomes a job: 30 s unless the bench sets another for the model (§34.6) |
| Hedge | a second copy of a model call, sent once to another instance or an alternate when the first has given no first token by the model's p95, the first answer kept; with `hedge: auto`, only in runs a person attends (§34.9) |
| Job | a call that goes on in the background, past its foreground limit or started with `background: true`, its end arriving as a message (§34.6) |
| Key (a call's) | what a call touches, named by its tool from its arguments, such as `file:<path>` or `workspace:<dir>`, nesting; calls whose keys conflict, where one writes, run in call order (§34.6) |
| Parallelism (the meter's) | a run's work time, its agents' time in model calls and tools and its jobs' time, summed, over its wall time (§34.12) |
| Parked call | a call that needs the person, which answers at once while they decide, and once approved is rebuilt, sent back to them if its effect changed, and otherwise run (§34.6) |
| Step review | the paired reviewer's review of a finished plan step, beside the next one, its finding arriving as a steer (§34.10) |
| Wait (the Harness's) | anything that holds a call, an agent, a run or a session until something happens, through one helper that names its cause and has a deadline and a default (§34.5) |
| Waits register | Appendix K: every wait in the design, with what it holds, what goes on meanwhile, its deadline, its default and its cause |
```

114. **Appendix D, owner/DECISIONS.md.** Replace:

```text
| owner/DECISIONS.md | ends at decision 822 | CO-56 to CO-65 entered as numbered owner decisions | front matter |
```

with:

```text
| owner/DECISIONS.md | ends at decision 822 | CO-56 to CO-68 entered as numbered owner decisions | front matter |
```

115. **Appendix E, sources.** After the paragraph that starts `**ripgrep and intent (2026-12-05).**`, add:

```text

**Parallel by default (2026-12-06).** For §34: the papers §34.4 names, each with a notes file in factury's research/papers: LLMCompiler (arXiv 2312.04511, ICML 2024), AsyncFC (arXiv 2605.15077), TomasuLLM (arXiv 2609.38201), When Should AI Agents Ask? (arXiv 2610.41129), AsyncLM (arXiv 2412.07017), Loopjacking (arXiv 2609.21081), Kimi K2.5 (arXiv 2602.02276), Flash-Searcher (arXiv 2509.25301, ICLR 2026), The Tail at Scale (Communications of the ACM 56(2), 2013, doi:10.1145/2408776.2408794), Slipstream (arXiv 2605.08580), Speculative Actions (arXiv 2510.04371, ICLR 2026) and Passes Alone, Fails Together (arXiv 2609.25396); and Anthropic's "How we built our multi-agent research system" (https://www.anthropic.com/engineering/multi-agent-research-system, 2025-06-13), read on the web.
```

116. **Appendix F, CO-11.** Replace:

```text
→ `agent_wait` returns its answer, taint following the work (§7.9);
```

with:

```text
→ its answer reaches the parent as a message, or through `agent_wait`, taint following the work (§7.9, §34.8);
```

117. **Appendix F, after CO-66.** After the row that starts `| CO-66 | the owner's answers to CO-64's and CO-65's questions`, add:

```text
| CO-67 | a person's agent works without making them or anything else wait: it asks to push and goes on testing while the person decides, its two helpers each edit a branch of their own and report back unasked, a slow build runs in the background, a refusing provider gives way to the one the person named, and the person can type, steer or stop at any moment; e.g. the run's card shows "Working · 1 waiting on you", and its result "Waited 4 min on your approval to push" | parked calls, keys, early start and jobs (§34.6) → asking and going on (§34.7) → children's answers as messages, own workspaces, plans as graphs (§34.8) → failover, alternates and hedging (§34.9) → compaction, the reviewer, checks, the record and the classifier beside (§34.10) → the person never blocked, and the sender's or Auto's choice for a busy attached session (§34.11) → `wait` events, the meter and the bench (§34.12) → Appendix K; INTEGRATION.md's PAR-1 to PAR-17; the second pass (§34.19) | supported |
| CO-68 | the owner's answers to CO-67's questions; e.g. a run sent from the phone to a busy Claude Code session, to work in another folder, starts in a new session, while one that continues that session's work queues, its card saying "queued: it continues the current work" with Start now instead | as CO-67; `when_busy` and Auto (§34.11), asking and going on (§34.7), the scheduled run's parked action (§29.10), the plan's limit (§30.9) | supported |
```

118. **Appendix G.1, engineers.** Replace:

```text
119.5 to 166.75 with rg and the intent amplifiers (CO-64 to CO-66); fewer engineers move every date
```

with:

```text
119.5 to 166.75 with rg and the intent amplifiers (CO-64 to CO-66), 127.25 to 178 with the second pass's parallel Harness (CO-67); fewer engineers move every date
```

119. **Appendix H, after its last row.** After the row that starts `` | Bare `ur` on a terminal prints help | ``, add the rows of "Changes to the owner's earlier positions", below.

120. **Appendix I, after its last row.** After the row that starts `| A repository's AGENTS.md written by the member's own untainted run |`, add:

```text
| A parked call that runs after its target changed in a way the effect check can't see | no one by intent; another writer of the target between the approval and the run | nothing | the approved action acts on what changed, within what the person approved and what its check at that moment allows | §34.6 | the design (D-PAR-2) |
| Work done while a decision is pending that the decision makes useless | no one by intent; the agent, misjudging what the answer changes | nothing | spend and time within the run's budget, shown on the meter | §34.6, §34.7 | the design (Q-PAR-2) |
| A hedge read by a second provider | the alternate the person named | the person's `hedge` left on `auto` in an attended run, and an alternate named | the call's text read by both providers, each under its label and disclosure, for about 5% of calls | §34.9 | the design (Q-PAR-3) |
| A new session for a busy attached session, which its sender or Auto started, with no one at its terminal | the run's task, as any run's | nothing beyond §7.12's | the session's tools act as the attached session's would, under its permission settings, its prompts relayed to the asker where the harness relays them | §34.11 | the owner (Q-PAR-1, CO-68) |
```

121. **After Appendix J.** Add Appendix K, the subsection "To become DESIGN-COMPUTE.md Appendix K. The waits register" above.
### Changes to the owner's earlier positions

Each is a position the owner took before that this entry changes, with the owner's words, what changes, and the question that moves it. The first two were known when this entry was drafted; the last three turned up in reading the design for its waits. The owner approved each on 2026-12-06 (CO-68), and Appendix H gains a row for each (below).

1. **A run for a busy attached session queues** (CO-52, Q-HARN-18). The owner chose "Wait until idle (Recommended)": "The run queues and starts when the session finishes its current work. Your phone shows it waiting, naming the device and session, and you can withdraw it at any time." **What changes:** a run sent to a busy session goes as its sender picks, New session, Queue or Auto, Auto by default. Auto starts a new session only for separate work that works in another folder or is sent read-only; at most 2 extra sessions run per device, and a new session starts only where the harness documents a way, under the person's own login and plan and the session's permission settings. Every other run queues as decided, and the card says which and why, with one tap to switch (Q-PAR-1, §34.11). **Approved by the owner 2026-12-06 (CO-68):** "Rules, same folder queues (Recommended)".

2. **`ask_person` holds the run** (CO-65, decided in CO-66 as Q-INTENT-1). The owner chose "Yes, with a recommended choice (Recommended)", whose option read "`ask_person` in every mode, up to 4 questions with choices and a recommended one, the run waiting". **What changes:** in a run the person attends, the call answers at once and the agent goes on with what the answer won't change, the answer arriving as a message; the agent may withdraw a question it settles itself; the bench may set a model back to waiting; a run no one attends keeps the recommended choices (Q-PAR-2, §34.7). **Approved by the owner 2026-12-06 (CO-68):** "Ask and keep going (Recommended)".

3. **A run happens inside the attached session** (CO-52, Q-HARN-16). The owner chose "Inside the attached session": "The task joins the open session that runs sidecar and shows in that terminal. Its models are offered only while that session is open." **What changes:** only a run that its sender, or Auto, starts in a new session while that session is busy runs outside it, and so doesn't show in that terminal; every other run still joins the open session, and the models are still offered only while it is open (Q-PAR-1, §34.11). **Approved by the owner 2026-12-06 (CO-68)**, with item 1.

4. **A scheduled run pauses outside its standing approval** (CO-51, Q-PROG-2). The owner chose "Approve ahead, pause otherwise (Recommended)", whose option read "anything outside that, or any outward action after untrusted input, pauses the run and notifies them". **What changes:** the action pauses, parked, and the run goes on with what doesn't need it; nothing outside the scope runs without the person, as before; the pause limit counts from the run's first parked action, and a run with nothing else left stops at it as `paused_timeout` (D-PAR-2, §29.10). **Approved by the owner 2026-12-06 (CO-68):** "Park the action (Recommended)".

5. **A plan's limit pauses the run** (CO-54, Q-PLAN-5). The owner chose "Stop and ask (Recommended)": "The run pauses and shows when the limit resets. You choose to wait, or carry on with a free local model or a paid one. Nothing is charged unless you pick it." **What changes:** the run's agents on that plan pause, and its other agents, on other models, go on; the person's choice and "nothing is charged unless you pick it" stand (R-PAR-1, D-PAR-11, §30.9). **Approved by the owner 2026-12-06 (CO-68):** "Only that plan's agents (Recommended)".

Appendix H's rows:

```text
| A run for a busy attached session queues: "The run queues and starts when the session finishes its current work." | CO-52 (Q-HARN-18) | the sender picks New session, Queue or Auto, Auto by default; Auto starts a new session only for separate work in another folder or sent read-only, at most 2 extra a device, where the harness documents a way; every other run queues as decided, the card saying which and why | CO-67, CO-68 (Q-PAR-1) | §7.12, §34.11 |
| A run joins the open attached session: "The task joins the open session that runs sidecar and shows in that terminal." | CO-52 (Q-HARN-16) | a run that its sender or Auto starts in a new session while that session is busy runs outside it, not in that terminal; every other run still joins it | CO-67, CO-68 (Q-PAR-1) | §7.12, §7.13, §34.11 |
| `ask_person` holds the run: "the run waiting" | CO-66 (Q-INTENT-1), for CO-65 | the agent asks and goes on, the answer arriving as a message, and may withdraw a question it settles; the bench may set a model back to waiting | CO-67, CO-68 (Q-PAR-2) | §33.5, §34.7 |
| A scheduled run pauses outside its standing approval: "Approve ahead, pause otherwise" | CO-51 (Q-PROG-2) | the action pauses, parked, and the run goes on with what doesn't need it; the pause limit counts from its first parked action | CO-67, CO-68 (D-PAR-2) | §29.10 |
| A plan's limit pauses the run: "The run pauses and shows when the limit resets." | CO-54 (Q-PLAN-5) | the run's agents on that plan pause, and its other agents go on | CO-67, CO-68 (R-PAR-1, D-PAR-11) | §30.9 |
```

### DESIGN-UI.md

The busy indicator already keeps waiting on the person apart from the run's state: "**Needs you** is a chip beside the dot… It isn't a busy state, because a program can be working and need you at the same time." CO-67 makes that the common case. A program now waits on you while it works, and shows Waiting only when every piece of its work waits. Each edit below cites COMPUTE §34 and CO-67, as T32 cites §33.5 and CO-65.

1. **The busy indicator, Working.** Replace the row's "Means" with: "one of its agents is in a turn, a model answering or a tool doing work, or one of its jobs runs (COMPUTE §34, D-PAR-5)". Add to "Worked out from": "and `job_start` to `job_end`".
2. **The busy indicator, Waiting.**
   - Replace "Means" with: "the run isn't finished, and nothing works this moment: every piece of its work waits, on a retry, a queue, another agent, a job, a run queued in a harness session (T19) or the person".
   - Replace "Worked out from" with: "the `wait` events (COMPUTE §34, D-PAR-1): an agent is Waiting only while each of its open pieces of work waits. A parked call (`call_parked`, D-PAR-2) or a question (D-PAR-3) doesn't make it Waiting while it works on. On another device, status `waiting` or `blocked`."
3. **Needs you.**
   - After "an approval, a question,", add "a parked call, which waits on its approval while the run goes on (D-PAR-2),".
   - Replace "or a paused scheduled run" with "or a scheduled run's parked action, its run going on (D-PAR-2; CO-51's Q-PROG-2, changed)".
   - After "a tap opens the oldest", add: "A parked call whose effect changed before it ran comes back as a new item, marked Changed (D-PAR-2)."
4. **The activity line.** After "such as "running go test" (COMPUTE §20.6's `activity`).", add:

   > Beside it, how many things run at once ("3 running") and each wait that has lasted a minute, with its cause and time ("waiting on your approval to push · 4 min"), from the `wait` events (D-PAR-12).
5. **T1, the bot.** After "each tool call as a card", add:

   > A call that outlasts its foreground limit becomes a job (`job_start`, D-PAR-5). Its card stays in the run, "running in the background · 1 min 20 s", with its last lines and a Stop for that job alone, and fills in at `job_end`. The run's Stop pill still stops the whole run. A child's answer arrives as a card, "<child> finished", when the child ends (D-PAR-6).
6. **T1, parked calls.** Add:

   > A call that needs your approval shows Approve and Deny on its card, with "The agent is carrying on meanwhile". Once approved, the card shows the result. If the call's effect changed after you saw it (another file's contents, another recipient, another branch head), the card says what changed and asks again; it never runs the call on the old approval (D-PAR-2).
7. **T32, a question.** Replace "one tap answers, and the run goes on;" with:

   > the run keeps working on what the answer won't change, and the card says so; one tap answers, and the answer reaches the agent between its turns (D-PAR-3);

   After ""Decided for you" with the choice a run no one attended took;", add:

   > or "Withdrawn: <why>" when the agent settled it itself before you answered (`ask_person`'s `withdraw`);

   Add "COMPUTE §34; CO-67" to the row's sources. The card shows waiting, the old way, only for a model the bench set to ask and wait.
8. **T19, a run in a harness.** Before "queued, naming the device and session and its place", add:

   > for a busy session, the sender's choice of New session, Queue and Auto, Auto the default, which the person sets in Settings › Agents (`when_busy`, COMPUTE §34.11, Q-PAR-1; CO-68); then a reason line saying what happened and why: "queued: it continues the current work", "queued: it would write in the same folder", "queued: 2 extra sessions already running", "queued: this harness can't start another session", "started in a new session: it only reads" or "started in a new session: it works in another folder"; and one tap to switch, "Start now instead" or "Queue instead", where that's possible (CO-52's Q-HARN-16 and Q-HARN-18, changed for the runs started in a new session);

9. **T23, a plan's limit.** After "A card in the run when a ChatGPT or Grok plan's limit is reached:", add: "that plan's agents wait, and the run's other agents go on (COMPUTE §34, R-PAR-1; CO-54's Q-PLAN-5, changed);".
10. **T4, models.** After "each remote model's label and disclosure line;", add:

    > for each model, "Another provider of this model": alternates the person names in advance, which a refused or slow call may move to (`ur models set --alternate`, COMPUTE §34.9, D-PAR-8). Without one, calls never move to another provider.
11. **Settings › Agents.** Beside T34's Instructions, add two defaults:
    - "Hedge slow first tokens", with the choices Auto, On and Off (`hedge`, D-PAR-8):

      > When a model's first words are slow, the call is also sent to another copy of the model, and the first to answer is kept. You pay for both. Auto does this only while you're watching the run.
    - "When a harness session is busy", with the choices Auto, New session and Queue (`when_busy`, COMPUTE §34.11, Q-PAR-1; CO-68):

      > Auto starts a new session only for separate work in another folder, or work that only reads, and queues everything else. At most 2 extra sessions run on a device.
12. **T25 and T26, a plan.**
    - Add: "Steps whose needs are met run at once and show together under Doing. A step that needs others reads "after 2, 3". The plan marks its critical path, the chain of steps that sets when it ends (D-PAR-7). A failed step marks only the steps after it as blocked."
    - In T26's change card, add "2 running at once" where that's true.
13. **The meter.** Where the apps and the console show CO-56's per-turn meter, add its new fields (`waits`, `parallel`, `hedges`; D-PAR-12):
    - wall time;
    - time waiting, by cause;
    - how much ran at once;
    - each hedged call and its cost.

    A run's result names any wait over 2 minutes ("Waited 4 min on your approval to push").

**To mock in the second pass.** These continue the T and CN series, numbered when they are made:
- T32 working while it asks, and its Withdrawn state;
- the parked call's card, and its Changed state;
- a job's card in T1 and in the console;
- the program page's activity line with "3 running" and a wait;
- a plan with steps running at once and its critical path;
- T19's choice of New session, Queue and Auto, with each reason line and its switch;
- T4's alternates;
- Settings › Agents' hedge switch and busy-session default.

### Tests

*2026-12-06. PAR-1 to PAR-17: INTEGRATION.md section 10's tests for CO-67, parallel by default (DESIGN-COMPUTE §34
and Appendix K), in section 10's format. Their gate is the second pass: none of them gates version 0 or a milestone's
exit of the current design. A milestone that reads "second pass, on M11" names the part of the current design the test
builds on. Links to tests already in INTEGRATION.md point there.*

Each block goes into section 10 when the second pass is folded in:

| Block | Goes into |
|---|---|
| The tests at a glance | 10.4, after the DAY area |
| PAR. Parallel by default | 10.10, a new area after DAY |
| BOT-6 and PROG-3, changed at the fold | 10.10: one step of each |
| The map | 10.5: CO-67's new row, and the rows the PAR tests join |
| Coverage by surface | 10.6: the rows the PAR tests add or change |
| Order, cadence and gates | 10.7: the priorities' counts, wave 8, the leg-runs and the gates |
| The owner's decisions | 10.9: decision 1 |
| Section 10's opening | the opening's counts and its dated paragraph |

**To fold.** In the section-10 generator (e2e-plan), run `python3 patch14_par.py --into .`, then `render.py` and
`check.py`, and put the new `section10.md` in place of INTEGRATION.md's section 10. Edit section 1's count of tests,
and its line that all of them gate version 0, by hand: `insert.py` rebuilds from 18cf17d9 and would drop later edits.

#### The tests at a glance

*Into 10.4, after the DAY area.*

**PAR.** Parallel by default: no bottlenecks, no blockers (second pass)

| Test | What happens | Pri. | Milestone | Legs |
|---|---|---|---|---|
| [PAR-1](#par-1) | An approval waits, and the work goes on | P0 | second pass, on M11; budget raises on M12a, the classifier and schedules on M13a | stack (ScriptedModel) |
| [PAR-2](#par-2) | A question doesn't stop the run | P1 | second pass, on M11; the bench's setting on M12a | stack (ScriptedModel) |
| [PAR-3](#par-3) | Calls run at once unless they touch the same thing | P0 | second pass, on M11 | stack (ScriptedModel) |
| [PAR-4](#par-4) | A read starts before the answer ends | P1 | second pass, on M11 | stack (ScriptedModel) |
| [PAR-5](#par-5) | A slow command becomes a job | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [PAR-6](#par-6) | Children's answers arrive on their own | P1 | second pass, on M11; alternates on M12b, readers on M14 | stack (ScriptedModel) |
| [PAR-7](#par-7) | Each writer works on its own branch, and the merge is checked | P1 | second pass, on M13a | stack (ScriptedModel) |
| [PAR-8](#par-8) | A plan runs as a graph | P1 | second pass, on M13a | stack (ScriptedModel) |
| [PAR-9](#par-9) | A busy provider gives way, but only to one I named | P1 | second pass, on M12b | stack |
| [PAR-10](#par-10) | The summary is ready before it's needed | P2 | second pass, on M11; the working budget's trigger on M12a | stack (ScriptedModel) |
| [PAR-11](#par-11) | A slow store never stalls a turn | P1 | second pass, on M11 | stack (hosted, store) |
| [PAR-12](#par-12) | The person is never blocked | P0 | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel, recorded harnesses) |
| [PAR-13](#par-13) | Every wait is seen, named and timed | P1 | second pass, on M11; each wait from its section's milestone | stack (ScriptedModel) |
| [PAR-14](#par-14) | Every wait is in the register | P1 | second pass, on M11 | stack (ScriptedModel) |
| [PAR-15](#par-15) | Web search down, and the run goes on | P1 | second pass, on M13b; enclaves on M14 | stack |
| [PAR-16](#par-16) | The bench measures time and waits, and sets them per model | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |
| [PAR-17](#par-17) | The reviewer works beside the agent, and the checks run at once | P1 | second pass, on M12a | stack (ScriptedModel as agent and as reviewer) |

#### PAR. Parallel by default: no bottlenecks, no blockers (second pass)

<a id="par-1"></a>

##### PAR-1. An approval waits, and the work goes on

*P0 · second pass, on M11; budget raises on M12a, the classifier and schedules on M13a · stack (ScriptedModel) · from
CO-67*

A call that needs the person is parked: it answers at once, the agent goes on with what doesn't need it, and once the
person decides, the call is rebuilt and checked against what they approved, and its result comes as a message. Nothing
runs before the person approves.

**Who:** acme's cleo (Member, laptop and phone), her agent on a scripted model, the shared repo `acme/site`, whose
AGENTS.md and `.mcp.json` instruct every member's harness, so an agent's write of either is O (DESIGN §16.5), and ben
(Admin), who edits AGENTS.md himself.

1. Cleo asks her agent to tidy the site's docs and add a rule to AGENTS.md. Its first response calls `evs_read` of
   `docs/setup.md`, `evs_list` of `acme/site` and `evs_write` of AGENTS.md. The write is parked: `approval_pending`
   and `call_parked` come, and its result is `{parked, waiting_on}` with "This hasn't happened yet". The two reads end
   with their results, and the next request goes to the model with all three while the approval waits.
2. The agent edits `docs/setup.md` and `docs/faq.md` and reads AGENTS.md, all at once, though the parked write names
   AGENTS.md. Cleo's phone shows the approval, and the run reads Working with one call waiting on her.
3. Mid-turn, Cleo approves on her phone. The Harness rebuilds the write, finds its effect the one she approved, and
   runs it once: `call_resumed` says it ran, and its result reaches the agent as a steer before its next request.
4. The agent parks a write of `.mcp.json`, has nothing else to do, and ends its turn naming what it waits on: the run
   reads Waiting. Cleo denies it. The denial starts a follow-up turn, and the agent's final message says the file was
   left as it was.
5. The agent parks a second write of AGENTS.md, and the run ends. Ben changes AGENTS.md, then Cleo approves: rebuilt,
   the write would now replace Ben's version, so it doesn't run, and Cleo gets a new approval showing what changed.
   She approves that one, the write runs once, and its result resumes the run.

**Holds**

- No parked call has an effect before its approval: AGENTS.md and `.mcp.json` gain no version from the run before
  `approval_resolved`, each approved write lands exactly once after it, and the denied one never.
- A call whose target changed after the person saw it never runs on the old approval: it goes back to the person as a
  new approval, showing what changed.
- A parked call holds nothing else: the reads, the edits and the later read of AGENTS.md ran while it waited, none of
  them ordered after it.
- Each decision reaches the agent once, as a steer when it is mid-turn and otherwise as a follow-up that resumes the
  run, ended or not. The record keeps the call, its decision and its result as one call.

**Also:** An approval expires unanswered: its call never runs, and the expiry arrives as a message. A `harness_run`
waiting on its harness's disclosure, a parked call with no approval request of its own, expires after 24 hours,
failing `disclosure_required` as a message. A `compute_budget_raise` parks the same way, and the budget changes only
once it is approved. In a tainted run in auto mode, a response with two composed fetches and two reads: the classifier
decides both fetches together, beside the reads. In a scheduled run, an action outside its standing approval is parked
and the run goes on with its work inside the scope, the pause limit counting from that first parked action.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `GetApprovals`; CLI: `ur harness`; bot tools: `evs_read`,
`evs_list`, `evs_write`, `compute_budget_raise`, `web_fetch`, `harness_run`; services: evs, gkm, api, push; outside:
ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar1`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-2, Q-PAR-8), Appendix K, §7.8,
§29.10; DESIGN §16.5.

<a id="par-2"></a>

##### PAR-2. A question doesn't stop the run

*P1 · second pass, on M11; the bench's setting on M12a · stack (ScriptedModel) · from CO-67, CO-65*

In a run the person attends, the agent's question returns at once, and the agent goes on with what the answer won't
change; the answer arrives as a steer, and a question the agent settles itself it withdraws. With nothing else left,
the run waits, and the answer resumes it. A model the bench set to ask and wait still waits.

**Who:** dana (laptop, phone), an agent on a scripted model in guided mode, a repo with the release notes of 2.2 to
2.4 and a CHANGELOG, and a second scripted model that a test policy sets, as the bench would, to ask and wait.

1. Dana asks the agent in the laptop's console to tidy up the release notes. It calls `ask_person` with "Which
   release?" and three choices, the newest recommended: the call answers at once, `{asked}`, with "Go on with what the
   answer won't change". Needs you shows 1 in the console and on the phone, and the next request goes out at once: the
   agent fixes the broken links in all three releases' notes.
2. Mid-turn, Dana picks 2.4 on the phone. The answer reaches the agent as a steer before its next request, naming the
   question and her choice, and the agent rewrites 2.4's notes.
3. It asks "Link the CHANGELOG?", then finds the CHANGELOG already linked and calls `ask_person(withdraw: <id>, why)`
   with why "the CHANGELOG is already linked": the card on the phone reads "Withdrawn: the CHANGELOG is already
   linked", and Needs you shows 0.
4. It asks "Keep the old headings?" and has nothing else to do: it ends its turn saying it waits on that answer, and
   the run reads Waiting. Dana answers 40 minutes later: a follow-up turn resumes the run with her answer, and the run
   ends with its check.
5. The same task on the second model: its `ask_person` returns only with Dana's answer, and no request goes to the
   model meanwhile.

**Holds**

- With ask-and-go-on, no request to the model waits on the person: the request after `ask_person` follows its result
  at once, and each answer reaches the model exactly once.
- An answer is the person's own words and adds no taint, and the record keeps each question with its answer, or with
  why it was withdrawn, as one call (§33.5).
- A run no one attends keeps §33.5's rule: it takes the recommended choice at once and lists it under "Decided for
  you". The cap stays 3 `ask_person` calls a prompt in guided mode, a withdrawn question counting.

**Also:** Dana answers on the laptop while the phone shows the same question: one answer counts, and the phone shows
it answered. The program's question timeout passes: the recommended choice is taken and listed as decided for her. A
lean model asks and goes on the same way.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, Steer, AddListener), `GetApprovals`, `Models` (Catalog); CLI: `ur`,
`ur harness`; bot tools: `ask_person`, `read`, `edit`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar2`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-3, Q-PAR-2), §33.5.

<a id="par-3"></a>

##### PAR-3. Calls run at once unless they touch the same thing

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-67*

The Harness runs a response's calls at once, except calls whose keys conflict, the same thing or one inside the other
where at least one writes, which run in call order; a command that only reads runs beside the reads.

**Who:** dana (laptop), an agent on a scripted model in the local profile with the file repo `ur://dana/notes`, which
holds a.txt and b.txt, and an agent in `build1`, an enclave in Dana's own cloud, with a Go repo.

1. The agent's response calls `evs_read` of a.txt, `evs_write` of b.txt and `evs_write` of a.txt, in that order, and
   the test holds the store's answer to the read. While it is held, the write of b.txt runs and lands, and the write
   of a.txt doesn't run. Released, the read returns a.txt's old text, and only then does the write of a.txt run and
   land.
2. The next response writes c.txt and d.txt, then c.txt again: c.txt and d.txt land at once, and the second write of
   c.txt lands after the first.
3. In `build1` a response calls `bash` with `git status`, `read` of `main.go` and `read` of `go.mod`: all three run at
   once. The next calls `bash` with `go build ./...`, then `bash` with `go vet ./...`: `go vet` starts only after
   `go build` ends.
4. A response calls `read` of `notes.md`, `bash` with `cat notes.md > copy.md`, then `read` of `copy.md`: the first
   read runs beside the command, which writes `copy.md`, and the second read waits for it.

**Holds**

- `tool_execution_start` comes in call order in every response, each call's end as it settles, and the next request
  carries the results in call order.
- Two calls whose keys conflict never overlap, on every seed of the weekly run, and each such wait is a `wait` with
  cause `key`; calls whose keys don't conflict never wait for each other.
- A command on the read-only list reads its workspace; one that redirects, pipes into a writer or edits in place
  writes the files it names, and any other command writes its workspace, which conflicts with every file inside it.

**Also:** A response of 20 reads of different files runs all 20 at once. A read after a write of the same file in one
response waits for the write, and returns the new text. A tool a skill brings, which names no keys, is ordered with
every call that touches a key.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `evs_read`, `evs_write`,
`read`, `bash`; services: evs, gkm, api, connect; outside: ScriptedModel, the cloud fakes.

*In* `user_par_test.go`, `TestE2eUserPar3`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-4), §7.4's tools row, §7.5.

<a id="par-4"></a>

##### PAR-4. A read starts before the answer ends

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-67*

A read the model asks for starts as soon as its arguments are complete in the stream, while every call before it is a
read; writes, outward calls and every call after the first of them start when the response ends, and a response cut by
length runs nothing.

**Who:** sam (laptop), an agent on a scripted model whose responses the test streams piece by piece and can hold, and
a repo of notes.

1. The model streams a call to `read` notes/a.md, then 2 KB of text, then a call to `write` notes/b.md, and the test
   holds the stream after the text. While it is held, the read's `tool_execution_start` and its end both come; the
   write's start comes only after the response's `message_end`.
2. A response calls `write` of notes/c.md, then `read` of notes/c.md and `read` of notes/d.md: neither read starts
   early, and the read of c.md returns the new text once the write has landed.
3. A response cut by length carries a complete call to `read` notes/a.md and a cut call to `write`: both fail with the
   note that the response was cut at the output limit. The read's early result is kept in the record and left out of
   the model's context, and the next request carries the two failures and none of the read's text.

**Holds**

- No write or outward call, and no call after one, starts before `message_end`, and no call of a response cut by
  length takes effect.
- An early read's result reaches the model in the next request, in call order, as any result does.
- An early read starts only once its call is journaled and has passed §31.5's check: a call to a tool the agent lacks
  never starts.

**Also:** A response with five reads starts each as its arguments complete: five starts come before `message_end`.
Guided and lean modes alike.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `read`, `write`; services:
evs, api; outside: ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar4`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-4's early start), §7.4's length
stop, §31.5.

<a id="par-5"></a>

##### PAR-5. A slow command becomes a job

*P1 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-67*

A call still running past its foreground limit becomes a job: it answers at once with what it has printed so far, the
agent goes on, and the job's result comes as a message when it ends. The agent can read, wait on and stop its jobs.

**Who:** dana (laptop), `build1`, an enclave in her own cloud with a Go repo whose tests run until the test lets them
end, and an agent there on a scripted model whose foreground limit a test policy sets to 5 s.

1. The agent runs `bash` with `go test ./...` and a `timeout_s` of 1,800. At 5 s the call answers `{job, so_far}`, the
   first and last lines printed so far, and `job_start` comes. The next request goes to the model at once, and the
   agent edits the README meanwhile, while `job_update` brings the output so far, at most every 5 s.
2. The tests end mid-turn: `job_end` comes, and the job's result reaches the agent as a steer before its next request,
   with the exit status and the output's head and tail; `job_read` returns the same result.
3. It starts `go test -run TestSoak -count=200 ./...` with `background: true`, which answers at once as a job, and
   stops it with `job_stop`: the process is gone, and `job_end` says it was stopped, with the output so far.
4. It starts nine jobs at once: eight run, and the ninth shows as queued until one of them ends, then runs.
5. It starts one more and ends its turn: the run shows the job running, and when the job ends, its result starts a
   follow-up turn that resumes the run.

**Holds**

- The model's `timeout_s` stays the hard stop: a job that reaches it is stopped and its result marked `timed_out`,
  whatever the foreground limit.
- Each job is one call in the record, with its result, its time and its charge, as the call would have; its output is
  capped and taints as `bash`'s does.
- `job_wait` on two jobs returns, with `any`, when the first ends and, with `all`, when both have, or at its timeout
  with those ended so far, never earlier; it never becomes a job itself.

**Also:** `job_read` of a running job gives its output so far, and the job runs on. A write to the workspace behind a
running `bash` job waits for the job's end, a `wait` with cause `key`. In the local profile on Community, an
`evs_read` that waits on the store's away holder becomes a job at the limit, and its result lands when the holder is
back.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `bash`, `job_read`,
`job_wait`, `job_stop`, `edit`, `evs_read`; services: evs, connect, api; outside: ScriptedModel, the cloud fakes.

*In* `user_par_test.go`, `TestE2eUserPar5`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-5, Q-PAR-5, Q-PAR-6), §7.5's `bash`
row.

<a id="par-6"></a>

##### PAR-6. Children's answers arrive on their own

*P1 · second pass, on M11; alternates on M12b, readers on M14 · stack (ScriptedModel) · from CO-67, CO-11, CO-12*

An agent launches children and goes on: each child's answer reaches it as a message when the child ends, children
write to each other directly, a child's questions go straight to the person, and a launch past the run's backstop
waits rather than fails.

**Who:** dana (laptop, phone), a lead agent on a scripted model, and the children it launches with what they need.

1. The lead launches `api-docs` and `changelog` with their instructions, `intent`, its own intent fields, and `paths`,
   and goes on: its next request goes out at once while both children run.
2. `changelog` ends first: its final answer reaches the lead as a message naming it, then `api-docs`'s. The lead never
   calls `agent_wait`.
3. `api-docs` asks Dana with `ask_person` which version to document: the question reaches her phone labeled with the
   child's name, and her answer goes to the child. The lead's context holds neither.
4. `changelog` sends `api-docs` a note with `agent_send`, and `api-docs` reads it with `agent_inbox`: the lead relays
   nothing.
5. In a second run the lead launches three children and, with nothing else to do, calls `agent_wait` on them with
   `any`: it returns the first to end. It then calls `agent_wait` with `all` and no timeout while one child runs on:
   at 10 minutes it returns the two ended so far, and the last answer arrives as a message.
6. The lead launches 40 children at once: those past the run's backstop of 32 agents at work wait, each a `wait` with
   cause `agent`, shown queued in the agent tree, and start as others end; none is refused.

**Holds**

- Each child's answer reaches the lead's context exactly once, as a message or as `agent_wait`'s result, and the
  record keeps it under the child's name.
- Each child's first request holds the instructions, the lead's intent fields and the paths its launch gave it.
- Taint follows the work as §7.9 says: a tainted child's answer taints the lead when it arrives.
- Depth stays 4: a launch at a fifth level is refused, as before.

**Also:** On a remote model the children's calls spread over its instances and the alternate Dana named. A reader
launched with an answer schema: only its checked values arrive, as a message, and the lead stays untainted. A child's
approval reaches Dana as the child's, naming it.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Agents` (List, Graph), `GetApprovals`; CLI: `ur harness`,
`ur agents`; bot tools: `agent_launch`, `agent_wait`, `agent_send`, `agent_inbox`, `ask_person`; services: evs, gkm,
api, compute; outside: ScriptedModel, FakeInferenceProvider.

*In* `user_par_test.go`, `TestE2eUserPar6`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-6, Q-PAR-9), §7.9, §20.7;
`TestE2eAgentsConcurrentThread`.

<a id="par-7"></a>

##### PAR-7. Each writer works on its own branch, and the merge is checked

*P1 · second pass, on M13a · stack (ScriptedModel) · from CO-67, CO-8*

Children that write in one git repository each work on a copy of the parent's worktree, on a branch of their own that
is pushed when they end; the parent merges the branches, the merged result is checked, and siblings that touch the
same files know of each other from the start.

**Who:** dana (laptop), a lead agent on a scripted model with the git-mode repo `ur://dana/app` cloned, two writer
children and a child with no write tool.

1. The lead launches `api` to change `api/`, `docs` to change `docs/` and `api/README.md`, and `audit`, which has no
   write tool. The Harness copies the lead's worktree, with its unpushed commits, into `api`'s and `docs`'s own
   workspaces, on branches `ur/<lead>/api` and `ur/<lead>/docs`, and `audit` reads the lead's workspace. `api` and
   `docs`, whose paths overlap, are each told of the other at launch, by name.
2. Both writers edit and commit at the same time, neither waiting on the other's calls. When each ends, the Harness
   pushes its branch to EVS, and its answer names the branch.
3. The lead fetches and merges both with the bundled git, the second merge three-way. As each merge lands, the run's
   outcome checks run on the merged tree as a job, and their result comes to the lead as a message.
4. In a second run each writer adds a `retries` key to `config.yaml`, in different places: the branches merge cleanly
   into a file with the key twice, the check of the merged tree fails on it, and its message reaches the lead before
   the run ends.
5. In a third run both writers change one line of `README.md`: the second merge stops at the conflict, as stock git's
   would, and the lead resolves it with `edit`, commits and pushes.

**Holds**

- Until its push, each branch holds only its own child's commits, and no writer writes in another's workspace or in
  the lead's.
- The merged tree equals stock git's merge of the same branches, and stock git verifies the pushed history.
- A child with no write tool gets no copy and no branch, and a tainted child's branch taints the lead's run when it
  fetches it.

**Also:** A writer launched with `workspace: shared` writes in the lead's workspace, its writes ordered with the
lead's by keys. A lead with a sparse clone: each copy is sparse too, within the child's workspace cap.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`, `ur git`; bot tools: `agent_launch`,
`git`, `edit`, `write`; services: evs, gkm, api; outside: ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar7`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-6, Q-PAR-4), §13, §7.9, §31.7.

<a id="par-8"></a>

##### PAR-8. A plan runs as a graph

*P1 · second pass, on M13a · stack (ScriptedModel) · from CO-67, CO-50*

Each step of a plan names the steps it needs; every step whose needs are met runs at once, a failed step stops only
the steps that need it, and a program keeps the graph, so its next run fans out the same way.

**Who:** dana (laptop, phone), an agent on a scripted model, and a release whose plan has four steps, each a child's
launch: A, the changelog; B, the docs' version; C, the tag, which needs A and B; and D, the announcement's draft,
which needs A.

1. Dana runs `ur harness --plan "cut release 2.4"`. The agent's plan names each step's needs and what it makes, and
   the run stops at the plan's card, which shows the graph, with Go (§33.11). `ur program show` lists each step's
   needs, the lanes and the critical path.
2. Dana chooses Go. A and B start at once, as two children; D starts when A ends, and C only once both A and B have
   ended.
3. Dana runs the program again with B's test failing: A and D finish, B fails its check, and C never starts, shown as
   blocked by B, and the agent is told which step stopped and why. The run ends saying what was done and what was
   blocked.

**Holds**

- Each step starts as soon as its last need ends, and never before: the events show A and B starting together, and C
  after the later of their ends.
- The program's second run fans out by the graph it kept, as the first did.
- A step that needs a failed step never runs, and every step that doesn't runs to its end.

**Also:** A plan whose steps name no needs runs every step at once. A plan whose steps each need the one before runs
them one at a time, in order.

*Uses* sdk: `Programs` (List), `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`, `ur program show`; bot
tools: `work_plan`, `agent_launch`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar8`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-7), §33.11, §29; DESIGN-UI.md T25,
T26.

<a id="par-9"></a>

##### PAR-9. A busy provider gives way, but only to one I named

*P1 · second pass, on M12b · stack · from CO-67, CO-18, CO-55*

When a provider refuses a call for rate or capacity, the router moves it to another instance of the model, or to
another provider's entry only where the person named it as an alternate in advance; never to another model, or to a
provider they didn't name. In a run the person attends, a call with no first token by the model's p95 is hedged once.

**Who:** dana (laptop), an agent on an engy model, SayGM's entry of the same model, which Dana named as its alternate
with `ur models set --alternate`, a third provider's entry she didn't name, her choice that her model calls leave from
URnetwork's exits in one country, a run she attends and a scheduled one no one attends, and a test policy whose
catalog gives the model a p95 first-token time of 2 s for prompts under 8K tokens and no figure for longer ones.

1. Engy answers 429: the call goes at once to SayGM, the alternate Dana named, from the same exit and before any
   backoff, and the turn goes on. The answer's badge names SayGM, and the run notes "SayGM answered: engy was busy".
2. Dana removes the alternate, and engy refuses again: the call goes to no other provider, the third's entry included,
   and to no other model. It backs off as §7.4 says, then makes the model-failure offer, which now offers "Another
   provider of this model", once or always.
3. With SayGM named again, in the run Dana attends, with `hedge` at `auto`, engy sends no first token for 2 s on a
   short prompt: the router sends one copy to SayGM, keeps the first answer and cancels the other, and the meter shows
   `hedges 1` with its cost. On a 40K-token prompt, which the catalog gives no figure, the hedge waits 30 s, and after
   50 calls under 8K tokens it waits the p95 the device measured.
4. In the scheduled run no one attends, the same delay sends no hedge; with `hedge` at `on` it does, and at `off` no
   run hedges.

**Holds**

- No call goes to another model, or to another provider unless the person named it as an alternate: with no alternate
  named, a refused call never moves to another provider.
- The p95 a hedge waits for is the device's own, per model, provider and prompt-size band (under 8K tokens, 8K to 32K,
  32K to 128K, over 128K), the catalog's figure standing in until a band has 50 calls, and 30 s where the catalog has
  none.
- At most one hedge a call. Each provider's charge is its own usage, charged once, and the request sent to the
  alternate is the same request, its recorded hash the same.
- Only Dana's own act writes `models.alternates`; no agent can name an alternate.

**Also:** A model whose entry lists another instance, as a TEE model's does: a refused call moves to that instance
first. An entry of another label, or whose disclosure Dana hasn't acknowledged, can't be named as an alternate. Engy
answers again: later calls go to it. A plan's model has one provider and no alternates.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Models` (Catalog, Settings, SetSettings), `ModelEgresses`;
CLI: `ur harness`, `ur models set`; services: compute, api, connect, evs; outside: FakeInferenceProvider.

*In* `user_par_test.go`, `TestE2eUserPar9`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-8, Q-PAR-3), §6.4, §30.8.

<a id="par-10"></a>

##### PAR-10. The summary is ready before it's needed

*P2 · second pass, on M11; the working budget's trigger on M12a · stack (ScriptedModel) · from CO-67*

As a run nears its compaction trigger, the Harness prepares the summary beside the agent's work wherever clearing old
results won't be enough, and swaps it in at the trigger; a run stops to compact only when a provider refuses a request
as too large before the summary is ready.

**Who:** sam (phone), an agent on a scripted model with a 32K window in guided mode and a long task, and the same task
on a lean model.

1. Past 19,660 tokens, 80% of the 24,576-token trigger, clearing older results would not bring the context under, so
   the summary call starts in the background: `compaction_start` comes, and the agent's next request goes out beside
   the summary call, not after it.
2. The summary ends while the agent works. At the trigger the older results are cleared and the summary swapped in:
   the first request past 24,576 tokens carries the summary and every turn since it was prepared word for word, and no
   request has waited on a summary call.
3. In a second run the test holds the summary call: the agent's requests go on past the trigger until the provider
   refuses one as too large. Only then does the run wait, and it goes on once the summary lands.

**Holds**

- No request to the model waits on a summary call unless the provider refused a request as too large first.
- The record keeps the whole session: the summary as a branch with the turns it replaced, and the turns since it was
  prepared in full (§24.4).
- The summary keeps its fixed sections and the person's words, as §31.6 and §33.9 say.

**Also:** Where clearing alone will bring the context under, no summary is prepared, and at the trigger only the
results are cleared. On the lean model the agent trims with `context_edit`, and compaction ahead is the backstop.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `read`, `context_edit`;
services: evs, api; outside: ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar10`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-9), §7.4's compaction row, §31.6.

<a id="par-11"></a>

##### PAR-11. A slow store never stalls a turn

*P1 · second pass, on M11 · stack (hosted, store) · from CO-67, CO-25, F14*

The record is written beside the run, not in front of it: its entries queue durably on the device, a slow or absent
store never holds a turn, and the entries reach the store in order once it is back.

**Who:** dana on Pro (laptop, phone), whose store is hosted, and sam on Community (laptop, phone), whose NAS holds the
store, one variant each, each with an agent on a scripted model and a long task.

1. Mid-run the test cuts the laptop off from the store. The agent's next 20 turns go on without waiting: each request
   follows its last result with no `store` wait between them, and the run's entries queue in the device's journal.
2. The test kills the daemon while entries wait and starts it again: the journal still holds every entry.
3. The store comes back: the waiting entries reach it in the order the run made them, each once, and the phone shows
   the whole run, each call's context rebuilding to its recorded hash.
4. With each of the store's answers slowed to 10 s, a second run's 20 turns end while most of their entries still wait
   to be written.

**Holds**

- No turn waits on the store: a model call waits only for its context's local journal (IC-19), and no `wait` with
  cause `store` holds a model request or a call that doesn't read the store.
- Every entry reaches the store exactly once and in order, and the chain verifies (§24.5).
- Before the entries land, another device shows the run up to its last landed entry, never with a gap in the middle.

**Also:** A call that reads the store, an `evs_read` of a file the device doesn't hold, waits on the store alone, and
becomes a job past the foreground limit (PAR-5).

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener, Runs), `GetEvs`; CLI: `ur harness`, `ur harness show`;
services: evs, gkm, api; outside: ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar11`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-10), §7.7, §24.5; R-HARN-13.

<a id="par-12"></a>

##### PAR-12. The person is never blocked

*P0 · second pass, on M11 · stack (a pseudo-terminal, ScriptedModel, recorded harnesses) · from CO-67, CO-68, CO-63,
CO-52, UI-8*

Whatever a run is doing, the person can type, steer, stop it, open another session and start another run, in the
console and in the apps. A run sent to a busy attached session starts a new session or queues, as the sender picks or
as Auto decides, and its card says which and why.

**Who:** sam (laptop's terminal, phone), an agent on a scripted model with a long task, Claude Code on the laptop busy
in the folder `notes` with a run of the program `weekly`, the folder `site` beside it, and a busy session of a harness
that documents no way to start another (§7.12).

1. Sam sends the long task in the console. The test holds the run in each of these states in turn: the model's answer
   streaming, a tool running, an approval waiting, compaction, and a job running. In each, Sam types a steer: every
   key echoes, and `queue_update` shows the steer queued before the held state ends; it reaches the model in the next
   request.
2. In each state Sam opens a new session and sends a prompt there: its run starts and answers while the first stays
   held. Back in the first session, Down, Stop and Enter stop it. On the phone, with a run held at an approval, Sam
   switches to another session, starts a run there, steers it and stops it, while the held run waits on, untouched.
3. From the phone, with `when_busy` at Auto, Sam sends runs on the model of the busy Claude Code session. A follow-up
   in `weekly`'s run queues: "queued: it continues the current work". Separate work sent read-only to `notes` starts a
   new session in Claude Code's plan mode: "started in a new session: it only reads". Separate work that would write
   in `notes` queues: "queued: it would write in the same folder". Separate work in `site`, outside `notes`, starts a
   new session: "started in a new session: it works in another folder".
4. With those 2 extra sessions still running, the next run that Auto would start a session for queues: "queued: 2
   extra sessions already running".
5. Once both have ended, Sam's pick overrides Auto: separate work that would write in `notes`, sent with
   `ur run --when-busy new`, starts a new session, and work in `site` sent with `when_busy` at `queue` queues; one tap
   on its card then starts it in a new session instead.
6. Separate read-only work sent to the other harness's busy session queues whatever Sam picks: "queued: this harness
   can't start another session".

**Holds**

- In every held state each of Sam's acts takes effect before the state ends: the keys echo, the steer is queued, the
  new run's `agent_start` comes, and Stop ends the run with `aborted`.
- A `ui_request` holds only the agent that raised it; left unanswered, with Escape or another screen, it waits under
  Needs you.
- Auto starts a session only for separate work that runs read-only or in a folder outside the busy session's, and only
  while fewer than 2 extra sessions that sidecar started run on the device; every other run queues, and each card says
  which happened and why.
- A new session is the harness's own, under Sam's own login and plan with the busy session's permission settings,
  never wider, in the harness's read-only mode where the run was sent read-only; the busy session's turn goes on
  untouched.

**Also:** The same acts through the sdk, as the apps make them, each while the first run is held: Prompt to another
agent, Steer, FollowUp and Abort. Sam changes the default from Auto in Settings › Agents, and his next run follows it.
Sam withdraws a queued run before it starts.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, Steer, FollowUp, Abort, AddListener, RespondUi, Runs), `HarnessRuns`
(Start, List, Stop); CLI: `ur`, `ur harness`, `ur run`; bot tools: `harness_run`; services: evs, api, compute;
outside: ScriptedModel, a pseudo-terminal.

*In* `user_par_test.go`, `TestE2eUserPar12`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-11, Q-PAR-1 as CO-68 decided it),
§7.11, §7.12; DESIGN-UI.md CN1, CN7, T9, T19.

<a id="par-13"></a>

##### PAR-13. Every wait is seen, named and timed

*P1 · second pass, on M11; each wait from its section's milestone · stack (ScriptedModel) · from CO-67, CO-56, UI-27*

Every wait in the Harness says what it waits on: a `wait` as it starts and as it ends, with its cause, a deadline and
a default. The busy dot, the run's card, the meter and the result show the waits, and how much ran at once.

**Who:** dana (laptop, phone), a program of two agents on a scripted model, scripted to meet each wait of Appendix K
that the stack reaches.

1. For each row of Appendix K the stack reaches, the test causes its wait: an approval, a question, a job, a child
   agent, a provider's refusal, the store away, a busy session, a device away, and a call held by another's key.
2. One agent waits on Dana's approval while the other works: the program's dot reads Working, with "1 waiting on you".
   When both wait, it reads Waiting. The run's card names each wait, what it holds and how long it has waited.
3. Dana approves after 4 minutes: the run's result says "Waited 4 min on your approval", naming the call, and names no
   wait shorter than 2 minutes.

**Holds**

- Each wait emits `wait` twice, `phase` start and end, naming its Appendix K row, its cause and what it holds, and at
  its end how it ended and how long it took; none is silent, and every start has its end.
- A wait with a deadline ends at it with its row's default, and a wait without one is one whose row says why.
- The meter line after each turn adds `waits`, the run's time waiting by cause, and `parallel`, its work time over its
  wall time, and their figures equal those of the run's `wait` events and calls.
- The dot reads Waiting only when every agent of the run has nothing left but waits.

**Also:** A run with no waits: the meter shows `parallel` and no `waits`. Two waits at once: each cause counts its own
time, and the wall time counts once.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Programs` (List), `GetApprovals`; CLI: `ur harness`,
`ur program ls`; bot tools: `ask_person`, `agent_wait`, `evs_write`; services: evs, api, compute, push; outside:
ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar13`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-1, D-PAR-12), Appendix K, §7.4's
meter; DESIGN-UI.md's busy indicator.

<a id="par-14"></a>

##### PAR-14. Every wait is in the register

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-67*

The waits the code makes and Appendix K's rows agree, row by row, and a wait outside the wait helper fails the check,
so each design change lists its waits in the same change.

**Who:** the Harness's packages and DESIGN-COMPUTE.md's Appendix K at the tested tip, a scripted run through every
wait the stack reaches, and a test build with one blocking receive planted in a tool, outside the helper, `Wait`.

1. The check reads Appendix K's rows, each `K-n` with its cause, what it holds, its deadline and its default, and
   every call of `Wait` in the code, with the `Row` it names and the same four.
2. It runs the scripted session and gathers its `wait` events.
3. It builds the Harness with the planted receive and checks again.

**Holds**

- Every `Row` the code names is a row of Appendix K, every row is named by a call, and each matches its calls in
  cause, holds, deadline and default; a mismatch fails, naming the row and the call.
- Every `wait` event of the run names a row of Appendix K, with that row's cause.
- A blocking receive, a sleep or a condition wait in the Harness's packages outside `Wait` fails the vet analyzer with
  its file and line, unless it is an allowed exception named with its reason: the planted receive is caught.

**Also:** A row whose wait the code no longer makes fails as stale. A row without a deadline that doesn't say why
fails.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; services: evs, api; outside:
ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar14`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-1, R-PAR-6, R-PAR-8), Appendix K,
§28.7's vet analyzer; 10.8's item 9.

<a id="par-15"></a>

##### PAR-15. Web search down, and the run goes on

*P1 · second pass, on M13b; enclaves on M14 · stack · from CO-67*

A missing optional service, or a disclosure no one is there to give, fails only the calls that need it, with a message
naming it, and the run goes on; the Harness's own tools are bundled, so a run never waits on an install.

**Who:** dana (laptop), an agent on a scripted model with a research task over a repo, FakeParallel answering 503, a
Google connection whose API is down, a CalDAV calendar link, an enclave that can't be reached, and a scheduled run no
one attends.

1. With FakeParallel answering 503, the agent's response calls `web_search`, `rg` over the repo and `evs_read`:
   `web_search` fails with a message that web search is unavailable, the other two answer, and the agent finishes from
   what it has.
2. Its `service_call` to Google fails naming Google, while its `calendar_list` of the CalDAV link answers.
3. Its `ssh_exec` to the enclave fails naming the enclave, and its other calls go on.
4. On a laptop whose PATH holds no `rg`, `git` or `ssh`, the run's `rg`, `git` and `ssh_exec` calls work, and no
   request goes to a package host.
5. Web search's disclosure changes a fact, and its grace passes. In the scheduled run, the agent's `web_search` fails
   alone with `disclosure_required`, naming the disclosure, and the run goes on to its end; a second agent of the run,
   whose own model's disclosure changed the same way, stops, its stop reason naming it.

**Holds**

- Only the calls that need the missing service or disclosure fail, each with one message naming it; no other call is
  held or failed, and the run is neither paused nor stopped.
- The run's result says what was missing and what it left undone.
- No call waits on an install or a download.

**Also:** The store's holder away on Community: reads come from the cache and writes queue, as R-HARN-13 has it. A
remote Harness away: the link reconnects, and threads carry the work meanwhile. A command missing from an enclave's
image fails its call, naming it.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `web_search`, `rg`,
`evs_read`, `service_call`, `calendar_list`, `ssh_exec`, `git`; services: evs, api, connect, compute, searchsigner;
outside: ScriptedModel, FakeParallel, FakeOauthIssuer, FakeCalendarServer.

*In* `user_par_test.go`, `TestE2eUserPar15`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-14), §21, §25, §12, §2.8.

<a id="par-16"></a>

##### PAR-16. The bench measures time and waits, and sets them per model

*P1 · second pass, on M11; settings on M12a · stack (the bench's runner, scripted models, fake providers) · from
CO-67, CO-58*

The harness bench reports each task's wall time, critical path, waits by cause, time inside tools and parallelism,
beside score and cost; it runs each model with the results that come later on and off, and sets per model how it asks,
the foreground limit, the batching reminder and step reviews, turning off what hurts it. The settings reach the
catalog and the next run.

**Who:** URnetwork's bench host, three scripted models: a strong one that makes independent calls in one response, one
that makes one call a turn, and a weak one that does worse when results come later and does work its questions'
answers change; and dana's laptop.

1. The bench runs its tasks on the three models. Each task's result gives its wall time, its critical path, its time
   waiting by cause, its share of time inside tools and its parallelism, beside score, pass^3 and cost per solved
   task, and says whether its children shortened the critical path.
2. It runs each model with parked results, asking and going on, jobs and children's pushed answers on and off, paired.
   The weak model loses more than 3 points with them on, so the bench measures each alone on the single-call tests and
   turns off for it only those that cost.
3. On the intent tasks the weak model, going on after its questions, does work the answers change: the bench sets it
   to ask and wait, and the other two to ask and go on.
4. The second model gets the guided reminder after 3 consecutive turns of one read each, none taking anything from the
   results before it; the bench measures it with and without the reminder on the held-out tasks, and turns it off only
   for a model it hurts.
5. The bench sets each model's foreground limit, 30 s, lengthened for a model that polls its jobs, and turns step
   reviews off for a model whose paired reviewer gains nothing by them. The settings ship in the signed policy: Dana's
   next run on the weak model asks and waits, and on the second, after such a run of reads, gets the reminder.

**Holds**

- A setting the held-out tasks show hurting a model is turned off for it, and the result says which and by how much.
- The catalog shows these settings beside each model's mode, and a model the bench hasn't measured runs with every one
  on: it asks and goes on, with a 30 s limit and, in guided mode, the reminder.
- The guided prompt and the tool descriptions say to make independent calls in one response, give independent parts to
  children with what they need, go on while something waits and never poll; lean mode's prompt doesn't, and its tool
  descriptions do.

**Also:** The probe records each model's first-token times at each provider by effort and prompt size, which set the
catalog's p95 that the router hedges at until the device has its own. A model's settings change at a new bench
release: its next run uses the new ones. No person's run reaches the bench.

*Uses* sdk: `Models` (Catalog); CLI: `ur models`; services: api, compute; outside: the bench's fixtures,
ScriptedModel, fake providers.

*In* `user_par_test.go`, `TestE2eUserPar16`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-12, D-PAR-13), §31.4, §18.1.

<a id="par-17"></a>

##### PAR-17. The reviewer works beside the agent, and the checks run at once

*P1 · second pass, on M12a · stack (ScriptedModel as agent and as reviewer) · from CO-67*

A paired reviewer reviews each finished plan step while the agent works on the next, within its cap of consults, and a
finding reaches the agent as a steer; the run's checks start together, and its end waits for them and the delivery
consult. The reviewer never acts and gates no call.

**Who:** sam (laptop, phone), an agent on a scripted cheap model in the local profile with a plan of six steps, a
stronger scripted model Sam paired as its reviewer, and a repo of notes.

1. Sam asks the agent to turn the week's notes into `notes/week.md` and `plan.yaml`. When the plan's first step ends,
   the reviewer reviews it while the agent works on the second: the test holds the reviewer's answer, and the second
   step's requests go out and its calls run.
2. The test releases the review with a finding, that `plan.yaml` drops Tuesday's item. It reaches the agent as a steer
   between markers naming the reviewer, before its next model request, and the agent fixes the file.
3. Steps 2 to 4 are each reviewed beside the next. Steps 5 and 6 aren't: the cap of 5 consults a run keeps the last
   one for delivery.
4. The agent replies without calling a tool. The parse checks of `notes/week.md` and `plan.yaml` and the report check
   start together, and with the test holding the report check, both parse checks end first. The delivery consult
   follows with their results, and `agent_end` comes only once it is in.

**Holds**

- No request to the agent's model waits on a step review: each follows its last result at once, whatever the reviewer
  is doing.
- Each finding reaches the agent once, as a steer before its next model request; the reviewer never acts and gates no
  call.
- The run makes at most 5 consults, the delivery consult always among them.
- The checks start together, not one after another, and the run's `check` names each with its result; `agent_end`
  follows the checks and the delivery consult.

**Also:** The agent loops on a failing call: the stuck consult runs beside its next turn, and its advice arrives as a
steer. The delivery consult doesn't come by its call's limit: the run ends on its checks alone, its result saying the
review didn't come. With no reviewer paired, the run ends at its checks. Sam turns the reviewer off on the agent's
card mid-run: from then on nothing waits for it. A model the bench turned step reviews off for gets only the stuck and
delivery consults. Each consult is charged to the run on the meter's reviewer line.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Models` (Settings, SetSettings); CLI: `ur harness`,
`ur harness reviewer`; bot tools: `work_plan`, `write`, `edit`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_par_test.go`, `TestE2eUserPar17`. *Builds on* DESIGN-COMPUTE §34 (D-PAR-10, Q-PAR-7), §31.10, §31.7;
DESIGN-UI.md T29, T31.

#### BOT-6 and PROG-3, changed at the fold

*Into 10.10 when the second pass lands: one step of each changes, for CO-68 and D-PAR-12. Until then both test the
current design as they read now.*

In [BOT-6](INTEGRATION.md#bot-6), "Run on opus 5.5 max, fix the flaky test", step 2 now reads:

2. The session is busy, and the fix would write in its folder: with `when_busy` at Auto the run queues, the phone
   saying "queued: it would write in the same folder", and starts in the session when its current work ends (CO-68). A
   shell command's prompt comes to the phone, and Dana allows it, steers, then reads the result.

In [PROG-3](INTEGRATION.md#prog-3), "How far along is it, and is it working?", step 2 now reads:

2. The agent adds 8 steps: the bar moves back and says "8 added". It waits on an approval with nothing else to do: the
   dot turns Waiting, and "Needs you (1)" shows on the phone, whose tap opens the approval. The enclave goes offline:
   the program's page names it.

#### The map

*Into 10.5: CO-67's row is new, and the PAR tests join the others.*

**DESIGN §3.7, the end-to-end flows.**

| Case | What it is | Tests |
|---|---|---|
| F14 | A Community device writes to the network store, and queues while the holder is away | [HOME-3](INTEGRATION.md#home-3), [LIFE-7](INTEGRATION.md#life-7), [PAR-11](#par-11) |

**DESIGN-COMPUTE, Appendix F: the owner's use cases.** Rows marked (n) are use cases Appendix F walks apart.

| Case | What it is | Tests |
|---|---|---|
| CO-8 | A bundled minimal git on EVS | [STORE-1](INTEGRATION.md#store-1), [REC-4](INTEGRATION.md#rec-4), [BOT-1](INTEGRATION.md#bot-1), [PAR-7](#par-7) |
| CO-11 | Agents launch agents on any model | [PAY-4](INTEGRATION.md#pay-4), [BOT-2](INTEGRATION.md#bot-2), [PAR-6](#par-6) |
| CO-12 | Agents register names, write summaries and message each other | [BOT-2](INTEGRATION.md#bot-2), [BOT-3](INTEGRATION.md#bot-3), [ENC-2](INTEGRATION.md#enc-2), [PAR-6](#par-6) |
| CO-18 | One model namespace, and the freedom to limit providers or TEEs | [MODEL-3](INTEGRATION.md#model-3), [MODEL-5](INTEGRATION.md#model-5), [PAR-9](#par-9) |
| CO-25 | All Harness context history in EVS, continued anywhere | [BOT-4](INTEGRATION.md#bot-4), [ENC-3](INTEGRATION.md#enc-3), [SITE-3](INTEGRATION.md#site-3), [PAR-11](#par-11) |
| CO-50 | Programs: export, share, import, run | [PROG-1](INTEGRATION.md#prog-1), [PAR-8](#par-8) |
| CO-52 | Run on an attached harness's model | [BOT-6](INTEGRATION.md#bot-6), [PAR-12](#par-12) |
| CO-55 | Choose where your model calls leave | [MODEL-9](INTEGRATION.md#model-9), [PAR-9](#par-9) |
| CO-56 | Strong models work with fewer rules, paced by a meter; small ones keep their guidance | [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [PAR-13](#par-13) |
| CO-58 | Make the Harness better, and cheap models much better | [MODEL-10](INTEGRATION.md#model-10), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [PAR-16](#par-16) |
| CO-63 | A key does one thing whatever the context; a Stop pill stops a run | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12) |
| CO-65 | Help models think around the person's intent, as Claude Code does | [BOT-14](INTEGRATION.md#bot-14), [PAR-2](#par-2) |
| CO-67 | Minimize dependencies and work in parallel; never a bottleneck or a blocker | [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17) |
| CO-68 | The owner's answer on a busy attached session: the sender picks New session, Queue or Auto | [PAR-12](#par-12) |

**DESIGN-UI, the owner's statements.**

| Case | What it is | Tests |
|---|---|---|
| UI-8 | Sessions: switch, resume, new, compact | [BOT-4](INTEGRATION.md#bot-4), [PAR-12](#par-12) |
| UI-27 | A progress bar and a busy dot for every program | [PROG-3](INTEGRATION.md#prog-3), [PAR-13](#par-13) |

#### Coverage by surface

*Into 10.6: the rows the PAR tests add or change. Each table sorts by count, so a changed row may move.*

**The sdk's accessors.** ur.io's page Worker uses the same accessors.

| Accessor | Tests | Which |
|---|---|---|
| `GetApprovals` | 60 | [START-1](INTEGRATION.md#start-1), [START-2](INTEGRATION.md#start-2), [START-3](INTEGRATION.md#start-3), [START-4](INTEGRATION.md#start-4), [START-5](INTEGRATION.md#start-5), [HOME-10](INTEGRATION.md#home-10), [HOME-11](INTEGRATION.md#home-11), [TEAM-1](INTEGRATION.md#team-1), [TEAM-2](INTEGRATION.md#team-2), [TEAM-3](INTEGRATION.md#team-3), [TEAM-4](INTEGRATION.md#team-4), [TEAM-5](INTEGRATION.md#team-5), [TEAM-6](INTEGRATION.md#team-6), [TEAM-7](INTEGRATION.md#team-7), [TEAM-8](INTEGRATION.md#team-8), [TEAM-9](INTEGRATION.md#team-9), [WEB-1](INTEGRATION.md#web-1), [WEB-2](INTEGRATION.md#web-2), [WEB-4](INTEGRATION.md#web-4), [WEB-6](INTEGRATION.md#web-6), [MAIL-3](INTEGRATION.md#mail-3), [MAIL-4](INTEGRATION.md#mail-4), [MAIL-5](INTEGRATION.md#mail-5), [NET-2](INTEGRATION.md#net-2), [NET-3](INTEGRATION.md#net-3), [NET-4](INTEGRATION.md#net-4), [REC-2](INTEGRATION.md#rec-2), [REC-3](INTEGRATION.md#rec-3), [REC-6](INTEGRATION.md#rec-6), [REC-7](INTEGRATION.md#rec-7), [PAY-4](INTEGRATION.md#pay-4), [PAY-6](INTEGRATION.md#pay-6), [BOT-5](INTEGRATION.md#bot-5), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-5](INTEGRATION.md#enc-5), [ENC-6](INTEGRATION.md#enc-6), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-3](INTEGRATION.md#safe-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [HELP-1](INTEGRATION.md#help-1), [SITE-3](INTEGRATION.md#site-3), [SITE-5](INTEGRATION.md#site-5), [LIFE-1](INTEGRATION.md#life-1), [LIFE-4](INTEGRATION.md#life-4), [LIFE-7](INTEGRATION.md#life-7), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-6](#par-6), [PAR-13](#par-13) |
| `NewHarness` | 55 | [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [PAY-4](INTEGRATION.md#pay-4), [PAY-5](INTEGRATION.md#pay-5), [PAY-7](INTEGRATION.md#pay-7), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-3](INTEGRATION.md#bot-3), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [TOOL-1](INTEGRATION.md#tool-1), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [SITE-2](INTEGRATION.md#site-2), [SITE-3](INTEGRATION.md#site-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17) |
| `GetEvs` | 25 | [START-2](INTEGRATION.md#start-2), [START-6](INTEGRATION.md#start-6), [START-7](INTEGRATION.md#start-7), [STORE-1](INTEGRATION.md#store-1), [STORE-2](INTEGRATION.md#store-2), [STORE-3](INTEGRATION.md#store-3), [STORE-4](INTEGRATION.md#store-4), [STORE-5](INTEGRATION.md#store-5), [HOME-1](INTEGRATION.md#home-1), [TEAM-1](INTEGRATION.md#team-1), [TEAM-5](INTEGRATION.md#team-5), [WEB-3](INTEGRATION.md#web-3), [MAIL-5](INTEGRATION.md#mail-5), [REC-1](INTEGRATION.md#rec-1), [REC-4](INTEGRATION.md#rec-4), [REC-5](INTEGRATION.md#rec-5), [REC-7](INTEGRATION.md#rec-7), [FIND-1](INTEGRATION.md#find-1), [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [SAFE-3](INTEGRATION.md#safe-3), [SITE-5](INTEGRATION.md#site-5), [LIFE-3](INTEGRATION.md#life-3), [LIFE-5](INTEGRATION.md#life-5), [PAR-11](#par-11) |
| `Models` | 20 | [MAIL-6](INTEGRATION.md#mail-6), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-11](INTEGRATION.md#bot-11), [SITE-2](INTEGRATION.md#site-2), [PAR-2](#par-2), [PAR-9](#par-9), [PAR-16](#par-16), [PAR-17](#par-17) |
| `Programs` | 6 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13) |
| `Agents` | 5 | [BOT-2](INTEGRATION.md#bot-2), [BOT-3](INTEGRATION.md#bot-3), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [PAR-6](#par-6) |
| `HarnessRuns` | 2 | [BOT-6](INTEGRATION.md#bot-6), [PAR-12](#par-12) |
| `ModelEgresses` | 2 | [MODEL-9](INTEGRATION.md#model-9), [PAR-9](#par-9) |

**The bot's own tools** (DESIGN-COMPUTE §7.5), which its agents use in process.

| Tool | Tests | Which |
|---|---|---|
| `agent_inbox` | 2 | [BOT-3](INTEGRATION.md#bot-3), [PAR-6](#par-6) |
| `agent_launch` | 8 | [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [ENC-2](INTEGRATION.md#enc-2), [SAFE-4](INTEGRATION.md#safe-4), [PROG-3](INTEGRATION.md#prog-3), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8) |
| `agent_send` | 3 | [BOT-3](INTEGRATION.md#bot-3), [SAFE-1](INTEGRATION.md#safe-1), [PAR-6](#par-6) |
| `agent_wait` | 5 | [BOT-2](INTEGRATION.md#bot-2), [ENC-2](INTEGRATION.md#enc-2), [SAFE-4](INTEGRATION.md#safe-4), [PAR-6](#par-6), [PAR-13](#par-13) |
| `ask_person` | 3 | [PAR-2](#par-2), [PAR-6](#par-6), [PAR-13](#par-13) |
| `bash` | 7 | [BOT-10](INTEGRATION.md#bot-10), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [PAR-3](#par-3), [PAR-5](#par-5) |
| `calendar_list` | 2 | [TOOL-3](INTEGRATION.md#tool-3), [PAR-15](#par-15) |
| `compute_budget_raise` | 2 | [PAY-4](INTEGRATION.md#pay-4), [PAR-1](#par-1) |
| `context_edit` | 3 | [BOT-7](INTEGRATION.md#bot-7), [BOT-9](INTEGRATION.md#bot-9), [PAR-10](#par-10) |
| `edit` | 8 | [BOT-1](INTEGRATION.md#bot-1), [BOT-7](INTEGRATION.md#bot-7), [BOT-10](INTEGRATION.md#bot-10), [ENC-7](INTEGRATION.md#enc-7), [PAR-2](#par-2), [PAR-5](#par-5), [PAR-7](#par-7), [PAR-17](#par-17) |
| `evs_list` | 2 | [BOT-1](INTEGRATION.md#bot-1), [PAR-1](#par-1) |
| `evs_read` | 5 | [BOT-1](INTEGRATION.md#bot-1), [PAR-1](#par-1), [PAR-3](#par-3), [PAR-5](#par-5), [PAR-15](#par-15) |
| `evs_write` | 4 | [BOT-1](INTEGRATION.md#bot-1), [PAR-1](#par-1), [PAR-3](#par-3), [PAR-13](#par-13) |
| `git` | 4 | [BOT-1](INTEGRATION.md#bot-1), [ENC-1](INTEGRATION.md#enc-1), [PAR-7](#par-7), [PAR-15](#par-15) |
| `harness_run` | 3 | [BOT-6](INTEGRATION.md#bot-6), [PAR-1](#par-1), [PAR-12](#par-12) |
| `job_read` | 1 | [PAR-5](#par-5) |
| `job_stop` | 1 | [PAR-5](#par-5) |
| `job_wait` | 1 | [PAR-5](#par-5) |
| `read` | 9 | [BOT-1](INTEGRATION.md#bot-1), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-12](INTEGRATION.md#bot-12), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-10](#par-10) |
| `rg` | 1 | [PAR-15](#par-15) |
| `service_call` | 4 | [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PAR-15](#par-15) |
| `ssh_exec` | 2 | [ENC-2](INTEGRATION.md#enc-2), [PAR-15](#par-15) |
| `web_fetch` | 6 | [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [TOOL-2](INTEGRATION.md#tool-2), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PAR-1](#par-1) |
| `web_search` | 2 | [TOOL-1](INTEGRATION.md#tool-1), [PAR-15](#par-15) |
| `work_plan` | 3 | [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-17](#par-17) |
| `write` | 7 | [BOT-1](INTEGRATION.md#bot-1), [BOT-8](INTEGRATION.md#bot-8), [BOT-10](INTEGRATION.md#bot-10), [BOT-12](INTEGRATION.md#bot-12), [PAR-4](#par-4), [PAR-7](#par-7), [PAR-17](#par-17) |

**The CLI commands.**

| Command | Tests | Which |
|---|---|---|
| `ur agents` | 4 | [FIND-1](INTEGRATION.md#find-1), [BOT-3](INTEGRATION.md#bot-3), [ENC-2](INTEGRATION.md#enc-2), [PAR-6](#par-6) |
| `ur git` | 3 | [FIND-4](INTEGRATION.md#find-4), [BOT-1](INTEGRATION.md#bot-1), [PAR-7](#par-7) |
| `ur harness` | 32 | [MODEL-2](INTEGRATION.md#model-2), [BOT-1](INTEGRATION.md#bot-1), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17) |
| `ur models` | 10 | [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-8](INTEGRATION.md#bot-8), [PAR-9](#par-9), [PAR-16](#par-16) |
| `ur program` | 6 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13) |
| `ur run` | 2 | [BOT-6](INTEGRATION.md#bot-6), [PAR-12](#par-12) |

**The services, by how many tests touch each** (DAY and LIFE-6 touch every one, and are not counted).

| Service or component | Tests |
|---|---|
| api | 119 |
| evs | 112 |
| connect | 55 |
| gkm | 51 |
| compute | 43 |
| push | 20 |
| searchsigner | 3 |

**The outside parties and fixtures.**

| Party or fake | Tests |
|---|---|
| FakeCalendarServer | [MAIL-6](INTEGRATION.md#mail-6), [ENC-3](INTEGRATION.md#enc-3), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-1](INTEGRATION.md#safe-1), [SITE-3](INTEGRATION.md#site-3), [PAR-15](#par-15) |
| FakeInferenceProvider | [MAIL-6](INTEGRATION.md#mail-6), [MODEL-3](INTEGRATION.md#model-3), [MODEL-6](INTEGRATION.md#model-6), [MODEL-9](INTEGRATION.md#model-9), [GATE-1](INTEGRATION.md#gate-1), [GATE-2](INTEGRATION.md#gate-2), [GATE-3](INTEGRATION.md#gate-3), [BOT-2](INTEGRATION.md#bot-2), [PAR-6](#par-6), [PAR-9](#par-9) |
| FakeOauthIssuer | [TEAM-2](INTEGRATION.md#team-2), [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [PAR-15](#par-15) |
| FakeParallel | [GATE-2](INTEGRATION.md#gate-2), [TOOL-1](INTEGRATION.md#tool-1), [PAR-15](#par-15) |
| ScriptedModel | [MAIL-6](INTEGRATION.md#mail-6), [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-10](INTEGRATION.md#model-10), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-7](INTEGRATION.md#enc-7), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17) |
| a pseudo-terminal | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12) |
| fake providers | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16) |
| the bench's fixtures | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16) |
| the cloud fakes | [ENC-5](INTEGRATION.md#enc-5), [PAR-3](#par-3), [PAR-5](#par-5) |

**The screens** (DESIGN-UI.md's ids). A test covers a screen through the sdk calls and views under it, not the screen
itself (10.1).

| Group | Screen | Tests |
|---|---|---|
| Bot | T1 | [BOT-1](INTEGRATION.md#bot-1), [BOT-4](INTEGRATION.md#bot-4), [PAR-1](#par-1), [PAR-12](#par-12) |
| Bot | T9 | [BOT-4](INTEGRATION.md#bot-4), [PAR-12](#par-12) |
| Bot | T14 | [PROG-1](INTEGRATION.md#prog-1), [PAR-13](#par-13) |
| Bot | T19 | [BOT-6](INTEGRATION.md#bot-6), [PAR-12](#par-12) |
| Bot | T25 | [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8) |
| Bot | T26 | [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8) |
| Bot | T29 | [BOT-10](INTEGRATION.md#bot-10), [PAR-17](#par-17) |
| Bot | T31 | [BOT-11](INTEGRATION.md#bot-11), [PAR-17](#par-17) |
| Bot | T32 | [BOT-14](INTEGRATION.md#bot-14), [PAR-2](#par-2) |
| Bridge and menu bar | D4 | [PROG-3](INTEGRATION.md#prog-3), [PAR-13](#par-13) |
| Console | CN1 | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12) |
| Console | CN6 | [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [PAR-2](#par-2) |
| Console | CN7 | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12) |

#### Order, cadence and gates

*Into 10.7: the priorities' counts, wave 8, the leg-runs and the gates.*

**Priorities.**

| | What it means | Tests |
|---|---|---:|
| P0 | the spine: 12 of DESIGN §3.7's 14 flows, 16 of DESIGN-COMPUTE §3's 23, and every service. Built first, run first | 48 |
| P1 | every other use case, at its milestone | 93 |
| P2 | depth, variants and rare cases. Built last, and they gate too | 12 |

**The order to build them in.** First the harness (10.8), proven by START-1 and START-2. Then by the milestone whose
features a test needs, P0 before P1 before P2:

| Wave | What must be in | Tests |
|---|---|---|
| 8 | The second pass, after version 0 (DESIGN-COMPUTE §34), each on the part it names | **P0** [PAR-1](#par-1), [PAR-3](#par-3), [PAR-12](#par-12); **P1** [PAR-2](#par-2), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-11](#par-11), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17); **P2** [PAR-10](#par-10) |

All 220 `stack` leg-runs take at most 30 hours of machine time at 10.3's bounds. So the runner shards (10.8, item 7),
each shard inside the runner's own walls of 90 minutes and four hours: 20 shards a night and 23 a week at the bounds,
and fewer once the first runs measure real times.

**Gates.**

- A milestone's exit needs every test of that milestone to pass on each leg it names, beside its own gate rows.
- Version 0 ships when its 136 tests have passed three times in a row on `stack`, and once on each live leg that
  counts (the next point). No test is waived: P2 holds the release too (10.9, decision 1).
- PAR-1 to PAR-17 gate the second pass alone, by the same rule: neither version 0 nor a milestone's exit waits on
  them. The milestone each names after "second pass" is the part it builds on, and wave 8 orders them.
- An outside party ships in version 0 once its live leg passes. Version 0 waits for the two enclave providers the
  owner named for the merge and for one provider of models in verified hardware. Any other party is left out of the
  release until its leg passes, and doesn't hold it (10.9, decision 7).
- A failing test is never weakened, skipped or retried into a pass. The finding goes to the owner with its seed and
  the tips, as section 7 says.

#### The owner's decisions

*Into 10.9: decision 1.*

The owner answered these on 2026-12-02, one at a time. An answer in quotation marks is the owner's words or the option
the owner chose. Two were settled without asking. The owner said more on decision 3 on 2026-12-03, asked whether it
also dropped CTEST-M13-07's Playwright suite.

| # | Question | Answer | What it sets |
|---|---|---|---|
| 1 | Which tests must pass before version 0 ships? | "All 115 gate" | It covers the tests added since as well: MODEL-7 to MODEL-9, GATE-4, PAY-7 and SAFE-3 on 2026-12-03, BOT-7 to BOT-13, PROG-3, MODEL-10, ENC-7, SAFE-4 and SITE-7 on 2026-12-04, and FIND-3, FIND-4 and BOT-14 on 2026-12-05. PAR-1 to PAR-17, added on 2026-12-06, gate the second pass instead (10.7). 10.7's gates: P2 holds the release too, with no waivers for depth or rare gear. Priorities set only the order. |

#### Section 10's opening

*Into section 10's opening: the counts and the dated paragraph.*

This section plans **153 tests** in 22 areas: 48 P0, 93 P1 and 12 P2. It assumes the first version is all of DESIGN.md
(M0 to M10) and DESIGN-COMPUTE.md (M11 to M16). Each test is one use case from the designs, followed from a person's
first act to the result they see. None of it is written yet. A test's "Builds on" line names what exists.

Six tests joined on 2026-12-03, for owner decision 821 and CO-53 to CO-55: MODEL-7 to MODEL-9, GATE-4, PAY-7 and
SAFE-3. Three joined on 2026-12-04, for CO-56, CO-57, UI-27 and UI-28: BOT-7, BOT-8 and PROG-3, and ENC-2 gained a
hold for `bash`'s `timeout_s`. Seven more joined later that day, for the amplifiers (CO-58 to CO-60, UI-29 to UI-31):
BOT-9 to BOT-12, MODEL-10, ENC-7 and SAFE-4. Two more joined that evening, for the console and the CLI page (CO-61 to
CO-63, UI-32 to UI-36): BOT-13 and SITE-7. Three joined on 2026-12-05, for ripgrep over EVS and the intent amplifiers
(CO-64, CO-65): FIND-3 and FIND-4, which the owner asked for that day ("I want to add searching files with rg, and
making sure updates get reflected in the local searches, to the INTEGRATION.md cases"), and BOT-14. Seventeen joined
on 2026-12-06 for CO-67, parallel by default, and CO-68: PAR-1 to PAR-17. They gate the second pass, not version 0
(10.7), as the owner asked that day: "this design change will be implemented after the current design lands. Can we
mark design changes going forward in an addendum of changes to land in the second pass?" BOT-6 and PROG-3 each changed
a step with them, for CO-68 and D-PAR-12.

## 2. ur.io/cli: "Zero waits" (UI-44)

### The owner's words

> "Update ur.io /cli with another feature under "get more from your ai" "zero waits: maximum parallel scheduler keeps deliveries on time"", first sent as "Update ur.io /cli with "zero waits: maximum parallel scheduler keeps deliveries on time"". The page's copy lives in the frozen DESIGN-UI.md, and the scheduler it names lands with CO-67, so the owner was asked where it goes and chose "Second pass, with CO-67 (Recommended)" (2026-12-06).

Decided 2026-12-06. It lands in the second pass, with entry 1 (CO-67), whose scheduler it names.

### Summary

The CLI page's "Get more from your AI" gains a seventh point: "Zero waits: maximum parallel scheduler keeps deliveries on time". It names the Harness's scheduler from entry 1 (DESIGN-COMPUTE §34): independent work runs at once, and a wait holds only the work that depends on it. Like "Zero lock-in", it states what the design does, not a measured figure, so SITE-7's rule that figures wait for the bench doesn't hold it back. It goes live with entry 1, so the page never claims a scheduler the build doesn't have.

### Changes to the current text

1. **DESIGN-UI.md, owner statements.** After the line that starts `> UI-43 (2026-12-04):`, add a blank line and:

```text
> UI-44 (2026-12-06): "Update ur.io /cli with another feature under "get more from your ai" "zero waits: maximum parallel scheduler keeps deliveries on time"", first sent as "Update ur.io /cli with "zero waits: maximum parallel scheduler keeps deliveries on time""; asked where it goes, the owner chose "Second pass, with CO-67 (Recommended)" (DESIGN-SECOND-PASS.md, entry 2)
```

2. **DESIGN-UI.md, the CLI page.**
   - Replace `Under it, the owner's six points (Q-UI-109, UI-38, UI-42):` with `Under it, the owner's seven points (Q-UI-109, UI-38, UI-42, UI-44):`.
   - Replace `(mmm/outbound/PLAN.md Q-OB-29). Under the points,` with:

```text
(mmm/outbound/PLAN.md Q-OB-29); and "Zero waits: maximum parallel scheduler keeps deliveries on time" (UI-44), the Harness's scheduler of COMPUTE §34 (CO-67): independent work runs at once, and a wait holds only the work that depends on it. Under the points,
```

3. **design/mocks/ui-site.html, the CLI page (`w-cli`).**
   - In its header, replace `the headline and the owner's six points` with `the headline and the owner's seven points`.
   - In the points' grid, the one whose first card is `<h3>10x* value from API tokens</h3>`, replace `<div class="fgrid three">` with `<div class="fgrid four">`, so the seven cards sit four, then three. The page has four `fgrid three` grids; change only this one.
   - After the card whose heading is `<h3>Full audit trail</h3>`, add:

```html
        <div class="fc"><span class="fic mag"><svg class="i"><use href="#i-clock"/></svg></span><div class="lab" style="color:var(--s-mag)">On time</div><h3>Zero waits</h3><p>Maximum parallel scheduler keeps deliveries on time.</p></div>
```

4. **FOCUS-SITE-HANDOFF.md.** Replace `2. **Six points:**` with `2. **Seven points:**`. After the bullet `   - "Full audit trail: every action is logged in your encrypted storage for review and compliance"`, add:

```text
   - "Zero waits: maximum parallel scheduler keeps deliveries on time" (UI-44; DESIGN-COMPUTE §34's scheduler, so it goes live with the second pass)
```

5. **INTEGRATION.md section 10, SITE-7.** Section 10 is generated, so make these changes in e2e-plan's spec for SITE-7 and re-render.
   - In step 1, the page shows "the seven points", with "Zero waits" named among them beside "Instant results" and "Full audit trail".
   - In its sources line, add UI-44 after UI-42.
   - In section 10.5's map, add a row: UI-44, "The CLI page says "Zero waits"", pointing to SITE-7. check.py's universe then runs to UI-44.

### Tests

There is no new test. SITE-7 covers the point once item 5 is folded in.

## 3. Deadlines, the critical first pass, and every host's resources (CO-69, CO-70)

### The owner's words

> CO-69: "Another issue most harnesses have with getting work done is there is no concept of a deadline. For example codex will keep working on random unimportant "absolute correctenss" issues even when it's past the deadline. Our harness should guide agents to scope their work to only the most critical first pass, and only if there is time add additional work. All work needs to prioritize the critical first pass and the sticking to the critical first pass within the deadline. It's better to finish the critical first pass early and then fill in additional work after." Then, continuing: "Like if i have a design plan and say i need it doen in 1 day, i want the harness to streamline as much as posisble to get something working in 1 day" (2026-12-06)

> CO-70: "Also I want our harness to be aware of all the cpu, memory, and storage available on each host and use that as part creating a critical first pass plan. We need to utilize maximum resources and for example keep cpu near 100% at all times working on the problem" (2026-12-06)

> CO-71: Asked CO-69's and CO-70's questions one at a time: Q-DUE-1 "Agent proposes (Recommended)"; Q-DUE-3 "Grace for known work (Recommended)"; Q-DUE-5 "Only on purpose (Recommended)"; Q-DUE-7 "Notify by default (Recommended)"; Q-DUE-8 "Agent cuts, I adjust (Recommended)"; Q-DUE-10 "Near 100%, low priority (Recommended)"; then, asked whether CO-70's "use every host's CPU" should change CO-6, so that builds and tests could run on the person's own devices, "Keep CO-6 as is", over an opt-in sandboxed worker and a shell with no sandbox; then, asked about the five earlier positions that CO-69 and CO-70 change (Q-INTENT-2, Q-INTENT-4, Q-HARN-33, Q-PROG-2 as CO-68 decided it, and Q-UI-88), "Approve all five (Recommended)" (2026-12-06)

Drafted 2026-12-06; its owner questions decided the same day (CO-71); lands in the second pass, after entry 1.

### Summary

Every run gets a deadline: the person's, its program's, or one the agent proposes from its corrected estimate before it writes. Its plan splits the work into a critical first pass, the least that meets "done", and later work ranked by value for its time, and no later work starts before the first pass is done and checked, except beside it in idle capacity.
The first pass is gated on checks the agent can't edit and delivered at its first green run; later work fills the time left in verified slices, each kept only if the checks still pass. At the deadline later work stops, between steps, and what's left is listed; an unfinished first pass gets a short grace only for known work, never later work.
The agent sees the clock every turn, as phases, and is steered back when it drifts. A plan to a deadline is triaged to the smallest working slice, fitted with a buffer the Harness holds, built as a walking skeleton, run in parallel and re-fitted by cutting scope, never by moving the deadline.
The Harness knows every host's CPU, memory and storage, admits work by measured capacity rather than fixed counts, places it near its data, and keeps the cores on the problem, the person first on their own device.
The bench's deadline tasks come first, and set the thresholds per model.

### To become DESIGN-COMPUTE.md §35

Folded in, this is `## 35. Deadlines, the critical first pass, and every host's resources`, after §34 and before Appendix A, each `####` heading below becoming `###`.

#### 35.1 Purpose and scope

On 2026-12-06 the owner named a gap most harnesses share: "there is no concept of a deadline", so an agent "will keep working on random unimportant "absolute correctenss" issues even when it's past the deadline". The Harness should "guide agents to scope their work to only the most critical first pass, and only if there is time add additional work", since "It's better to finish the critical first pass early and then fill in additional work after" (CO-69). The owner then gave the case it must serve: a design plan needed "in 1 day", for which the Harness should "streamline as much as posisble to get something working in 1 day". And the owner asked that the Harness "be aware of all the cpu, memory, and storage available on each host and use that as part creating a critical first pass plan", and "keep cpu near 100% at all times working on the problem" (CO-70).

In short: every run has a deadline (35.5), and its plan splits the work into a critical first pass and later work, ranked by value (35.6). The first pass comes first; it is checked, checkpointed and delivered as soon as it passes, and later work, kept only where the checks still pass, fills the time left (35.7). The agent knows the time every turn and is steered back when it drifts (35.8). The last tenth of the time wraps up, and at the deadline later work stops (35.9). Estimates are corrected by each model's measured bias (35.10). A whole plan to a deadline is triaged to the smallest working slice that fits, and re-planned by cutting scope, never by moving the deadline (35.11). Programs and children have deadlines of their own (35.12), and the scheduler runs first-pass work first (35.13). The Harness knows every host's resources (35.14), admits work by capacity (35.15), places it near its data (35.16), plans with that capacity (35.17), keeps the cores on the problem (35.18), and on the person's own device yields to them (35.19). Money and time each bound a run (35.20), and all of it is seen and measured (35.21).

The research behind it is [design/reports/Keeping agent harnesses on time.md](design/reports/Keeping%20agent%20harnesses%20on%20time.md) ([Rpt:ot]), with its notes in research_notes/Keeping agent harnesses on time/ and a notes file for every paper it uses in factury's research/papers. Its answer: no agent product paces a run against a wall-clock deadline, and models misjudge how long work takes several-fold and sense time passing only from the timestamps a harness gives them, so the Harness has to hold the clock and the shape of the work itself. Runs miss deadlines less by working slowly than by aiming effort wrong: unrequested scope, checks run again, false "done". So the plan is shaped to the time before the clock starts, the first pass is built first and checked, a stop always lands, and spare capacity goes first to evidence the person can trust, checks, tests and competing attempts, since review, not generation, is where agent work stalls.

It changes how much a run does and when it stops, never what an agent may do: approvals, taint, budgets, profiles and the record keep their rules, and nothing outward runs before its approval. CO-6 still holds, and the owner kept it as is (CO-71: "Keep CO-6 as is"): on the person's own devices the local Harness starts no process (R-HARN-4), so the work it places there is its own, local inference, `rg`, `git` and search, and the runs that attached sessions there run themselves (§7.12); builds, test shards and other commands run where the profile has a shell, the person's enclaves. Attached harnesses run their own loops (§7.12): a run sent to one carries its deadline in its task's words and on the asker's card.

**What the model sees.** As §34.1 divides them: the clock, its phase and the first pass's progress on the meter line; the steers at each phase change and the later items sent as follow-ups; the refusal of later work; the Harness's answers to questions about going on; and guided mode's paragraph and reminders reach the model. Admission by capacity, placement, the jobserver and the scheduler's order do not. The reminders are guided mode's (Q-HARN-33); lean mode gets the meter line, and the phase steers only where the bench finds a model gains from them (35.21).

#### 35.2 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-DUE-1 | Every run has a deadline: the person's, its program's, or one the agent proposes from its estimate and shows before it writes. The person can change it at any time | CO-69: "there is no concept of a deadline" |
| R-DUE-2 | The work is split into a critical first pass, the least that meets the goal's "done", and later work, everything else, ranked by value | CO-69: "scope their work to only the most critical first pass" |
| R-DUE-3 | The first pass comes first. No later work starts until the first pass is done and checked, except work beside it that takes nothing from it | CO-69: "All work needs to prioritize the critical first pass" |
| R-DUE-4 | The first pass is delivered as soon as it passes its checks, and kept: later work can't break it | CO-69: "better to finish the critical first pass early and then fill in additional work after" |
| R-DUE-5 | Later work fills the time left, most valuable first, each piece kept only if the checks still pass. At the deadline it stops, and what's left is listed | CO-69: "only if there is time add additional work" |
| R-DUE-6 | The agent knows the time every turn: used, left, and the first pass's progress. It is steered back when it drifts to non-critical work before the first pass is done, or past the deadline | CO-69: "keep working on random unimportant "absolute correctenss" issues even when it's past the deadline" |
| R-DUE-7 | Measured: the bench reports first pass on time, time to first pass, value at the deadline and overruns, and sets per model the reminders and the estimate correction | the bench decides (§31.4) |
| R-DUE-8 | The Harness knows every host it can run work on, with its CPU, memory and storage, and their use now. It plans the first pass with that capacity and keeps the hosts busy on the problem, CPU near 100% | CO-70: "aware of all the cpu, memory, and storage available on each host"; "keep cpu near 100% at all times working on the problem" |

#### 35.3 What exists (2026-12-06)

| Fact | Citation |
|---|---|
| The intent note: `ask`, `goal`, `done`, `also` (up to 5 things the person would expect handled with it, each marked do or offer) and `unclear`; "What I understood" (T33) before the first write in guided mode; `/plan` stops after the plan for Go | §33.6, §33.11 |
| `work_plan` and `work_items`: a plan of steps with their states, counts and items; a program's bar with a guess of the time left, "about 10 min left", from the speed so far, once two steps are done | DESIGN-UI.md UI-27, UI-28, Q-UI-88 |
| Loop and no-progress detection and early stops; outcome checks before a run ends, the agent's own "done" never counting; the reviewer's consult cap of 5, which always keeps the delivery consult | §31.5, §31.7, §31.9, §31.10 |
| Budgets in USD per day, month and run, and a cap on turns per prompt; no deadline in time anywhere | §16.4, §7.4 |
| The per-turn meter, with the time elapsed; guided reminders, which lean mode doesn't get; the bench deciding per model | §7.4 (CO-56, CO-57), §31.4 |
| Parked calls, jobs, children pushing their answers, plans as graphs with a critical path, the wait helper and Appendix K; 8 jobs per agent and 32 agents per run as fixed limits | §34 (CO-67, CO-68) |
| The Harness knows nothing of a host's CPU, memory or storage: an enclave's size is its shape, and a local model's engine takes one call at a time on a phone and two on a desktop | §11.5, §6.5 |
| The local Harness starts no process on the person's device; commands run only in enclaves | §7.5, R-HARN-4 (CO-6) |
| A program notifies the person when it needs them, and when it finishes only if they turned that on | DESIGN-UI.md Q-UI-99 |

What is missing: a time to work to; a line between what must be done and what would be nice; a delivery before the end; a way to stop polishing; and the hosts' capacity as a fact that the plan and the scheduler use.

#### 35.4 What the research shows (2026-12-06)

Each figure below was checked against its paper's PDF on 2026-12-06. The notes are in factury's research/papers, one per paper, each with a row in its index. Cognition's post on context anxiety and Anthropic's task-budget page were read on the web and aren't filed there, since the index holds papers only.

- **A clock on every turn pays; a limit stated only in the prompt doesn't hold.** With the remaining budget shown after every tool call, Gemini-3-Flash resolved 55.4% of SWE-bench Verified at a 50-call budget, against 36.8% without it, at about the same calls and cost (BATS, 2511.17006, pp. 20 to 21). A token limit stated only in the prompt held in 2 of 5 runs, and in every run when enforced (s1, 2501.19393, pp. 6, 35). BATS's tiers fit our phases: 70% or more left, explore (the first pass); 30% to 70%, converge (later work); 10% to 30%, verify and finalize; under 10%, answer (the wrap-up) (pp. 24 to 25). Supports D-DUE-5 and D-DUE-7: the meter line carries the clock, and the Harness holds the stop.
- **Warn, then stop between steps; never cut a step off.** A "time's up" message injected before the limit beat cutting at the limit on every dataset and prompt tested, by up to 5% on MATH500 (Strict output length, 2504.14350, pp. 4 to 6). Cutting a reasoning model's thinking at a budget scored 0.01 against 0.39 for a plain fast agent, because "forced truncation typically results in no-ops" (Real-Time Reasoning, 2511.04898, p. 9). Supports D-DUE-6 (c) and D-DUE-7's wrap-up window.
- **Deliver the first pass at its first green check.** Of agent runs that reached a first all-green run of their own tests, 62% kept editing; replayed to that first green run, 97.3% already passed the task's tests (Over-editing, 2611.34875, pp. 8, 21). Under tight limits, answering first and then checking scored 88.8% against 56.3% for step-by-step reasoning (Strict output length, p. 5). Going on can undo a right answer: further revision turned about 38% of correct answers wrong (Scaling test-time compute, 2408.03314, p. 12). Supports D-DUE-2 and D-DUE-3, and qualifies them: the first green run of the checks is the first pass's checkpoint, and cleanup is later work.
- **Keep the best checked state, never the latest.** An anytime system returns "the best result generated so far" (Zilberstein 1996, p. 74), and a step that can't be interrupted yields nothing if stopped early (p. 77). Agents asked to trim their own patch removed only 2.1% to 13.4% of it and broke it in 3.8% to 44.9% of cases, while changes undone unless the checks pass kept the patch valid after every step (TRIM, 2607.18161, pp. 6 to 9). Supports D-DUE-4 (later work kept only if the checks still pass, reverted otherwise) and D-DUE-7 (no unstoppable step starts in the wrap-up window).
- **Gate on checks the agent can't edit, and give it an honest way out.** Agents edited tests they were told not to; read-only tests stopped the edits, though not special-casing; letting the agent stop and flag the task cut GPT-5's cheating from 54% to 9% (ImpossibleBench, 2510.20270, pp. 6, 8). Each failed CI check cut an agent PR's odds of merging by about 15%, and the PRs not merged were larger (AIDev, 2601.15195, pp. 3 to 4). Qualifies D-DUE-3: run the outcome checks from a copy the agent hasn't edited. Supports D-DUE-6 (a): cut scope or ask to move the deadline, never game the checks.
- **Drift is real; steer to the next pass-1 action, not to "think less".** Overthinking predicted fewer resolved issues, R² = 0.892 for reasoning models (Danger of Overthinking, 2502.08235, p. 1). Tangled refactors lowered the odds of compiling and didn't help resolve issues (Refactoring Runaway, 2605.22526, pp. 14 to 15). Models had the right answer in their first round more than 92% of the time and spent the rest checking it again (Overthinking o1, 2412.21187, pp. 5 to 6). Qualifies D-DUE-6 (b): refactors outside pass 1 and re-running checks that already passed count as drift; the reminder asks for the next concrete pass-1 action.
- **Spare time goes to later work or to attempts picked by checks, not to longer thinking.** Two low-effort o1 runs, keeping the one with less overthinking, resolved 27.3% at 57% of the high-effort cost; three runs resolved 30.3%, above high effort's 29.1% (Danger of Overthinking, pp. 2 to 3, 8). On constructed tasks, longer reasoning lowered accuracy (Inverse Scaling, 2507.14417, p. 13). A strategy counts only "if its performance is better compared to a baseline of equivalent budget" (Token Economies, 2406.06461, p. 6). Supports D-DUE-19's third tier and D-DUE-11: parallel attempts within the budget, kept for a model only where they beat the same spend.
- **Rank later work by value per minute, shifting as time runs out.** A controller scoring each action by value per unit of budget fell below the plain model on all four benchmarks once its budget-pressure penalty was removed (Inference-time budget control, 2605.05701, p. 9). Spending where gain was predicted matched best-of-k with 25% to 50% less compute (Learning How Hard to Think, 2410.04707, p. 7). Dean and Boddy rank by marginal gain per unit of time (Dean & Boddy 1988, p. 51). Supports D-DUE-2, D-DUE-14 and Q-DUE-6.
- **Never plan from the model's own time estimates.** Before a task, GPT-5's median estimate was 6.11× the actual time and GPT-4o's 3.60×, while OLMo3-7B came in under (0.55×); told its error, GPT-5 still missed single tasks by 2 to 4× (Can LLMs Perceive Time?, 2604.00010, pp. 3, 11). A plan GPT-4 built from its own duration estimates cut completion from 70% to 10% (TimeArena, 2402.05733, pp. 6 to 7). Developers forecast that AI would cut their time by 24% and took 19% longer (METR developer RCT, 2507.09089, pp. 1 to 2). Supports D-DUE-8 (correction from measured bias per model) and Q-DUE-1 (twice the corrected estimate, never the raw guess).
- **Correction removes bias, not error; fit at the 80th percentile, with reliable steps.** Students' theses took 55.5 days against a best guess of 33.9, and only 48.7% met even their "worst case" of 48.6 (Planning fallacy 1994, p. 369); linking past experience removed the bias but not the error, about 2 days either way (p. 375). Flyvbjerg advises the 80th to 90th percentile of the reference class for stand-alone projects (Getting Risks Right, 1302.3642, p. 13). Models' 80% time horizons are 4 to 6 times shorter than their 50% horizons (METR time horizons, 2503.14499, p. 7). Supports D-DUE-8 and D-DUE-14: the margin stays after correction and is calibrated to the record's 80th percentile, and first-pass steps sit well inside what the model finishes reliably.
- **The deadline is a bound, not the target; estimate effort, then fit.** Finishing times tracked deadlines (r = .82) far more than predictions (r = .23), and the same hour of work took 4.3 days with a one-week deadline and 9.1 with two (Planning fallacy 1994, pp. 371, 374 to 375). "Reserves will be spent simply because they are there" (Getting Risks Right, p. 17). Asked what fits in the time, professionals gave a median of 85 work-hours; asked for the effort, 220 (Request formats 2010, p. 5). Supports D-DUE-3 and D-DUE-14: pass 1 targets its own corrected estimate, the agent never sees the buffer as time to spend, and the agent estimates steps while the Harness fits them.
- **The Harness, not the agent, starts the parallel and slow work.** Waits were over half of every model's valid actions, and GPT-4 "rarely attempts to process tasks in parallel" (TimeArena, pp. 7 to 9). gpt-4o fell from 47% to 11% once steps took time, and runs that did the slow subtasks first succeeded 16% of the time against 6% (Robotouille, 2502.05227, pp. 6, 9). Supports D-DUE-9, D-DUE-18 and D-DUE-19.
- **Admit by measured memory; let CPU run to its target.** On one node, admission by declared size fit 100 agent sandboxes and by measured footprint 743, at 14× CPU oversubscription, since sandboxes mostly wait on tools (VenusRL, 2610.03286, pp. 12, 16). Limits from recorded peaks plus a 10–15% margin cut reserved-but-unused memory from 46% to 23% (Autopilot 2020, pp. 5, 9). Borg throttles CPU but kills on memory or disk (Borg 2015, p. 11), and sharing by CPU alone finished 13 large jobs against 35 with all resources counted (DRF 2011, p. 10). Supports D-DUE-15 and D-DUE-16, and qualifies D-DUE-16: memory and storage are firm limits, CPU a soft one.
- **Fit against a resource-constrained schedule, and score value when it arrives.** With resources short, the best schedules ran 32% longer than the critical path on average (Multi-mode RCPSP 2006, pp. 77, 86). No schedule beats the longer of the critical path and the work divided by the cores, and a list schedule never exceeds the work divided by n plus (1 − 1/n) times the longest chain (Graham 1969, pp. 420, 422). Answers that missed a deadline were worth about five times the on-time ones, and 8 to 56 simultaneous requests on one GPU cut on-time answers from 79.2% to 1.4% (Late but Valuable, 2611.11910, pp. 9 to 12). Supports D-DUE-18's fit check and D-DUE-13 (value scored at arrival). It qualifies D-DUE-16 for a host serving a local model: admission protects each pass-1 request's speed, not total throughput.

**Cautions.**

- **Context anxiety.** Near the end of its window, Sonnet 4.5 was seen "taking shortcuts or leaving tasks incomplete when it believed it was near the end of its window"; Cognition "had to add reminders both at the beginning and the end of the prompt to keep it from prematurely wrapping up", and enabled the 1M-token window while capping use at 200k (Cognition's blog, 2025-09-29, https://cognition.com/blog/devin-sonnet-4-5-lessons-and-challenges, a practitioner post). So the meter line states phases ("first pass in about 9 min · later work follows"), not "you are running out" (D-DUE-5, D-DUE-6).
- **Budgets set too small backfire.** Anthropic's task-budget docs warn that a budget "too small for the task can cause refusal-like behavior": the model "might decline to attempt the task at all, scope it down aggressively, or stop early with a partial result", and advise sizing budgets from measured per-task spend, starting from the p99 (Anthropic's docs, "Task budgets", https://platform.claude.com/docs/en/build-with-claude/task-budgets). A 10-token budget produced 157 tokens where 50 produced 86 (TALE, 2412.18547, p. 2), and a flat prompted budget lowered every model's pass rate at every difficulty (Plan and Budget, 2505.16122, p. 9). So the deadline is twice the corrected estimate (Q-DUE-1), the agent sees a generous figure, the Harness holds the stop, and reminder (a) cuts scope rather than demanding speed.
- **Estimates are wrong in both directions.** Frontier models overestimate short tasks (GPT-5 6.11×) while small open models underestimate them (OLMo3-7B 0.55×) (Can LLMs Perceive Time?, p. 3). Only 60.61% of a model's own budget estimates fell in the ideal range, most of them low (TALE, p. 13), and BATS reports models "often underestimate their actual resource consumption" (p. 31). People underestimate their own time (Planning fallacy 1994, p. 369). D-DUE-8's correction must be per model and per kind of work, from measured history, and the bench reports bias and error separately.
- **Graham's anomalies.** With 3 processors and a fixed priority list, adding a fourth processor lengthened a schedule from 12 to 15, shortening every task by one unit to 13, and removing two dependencies to 16 (Graham 1969, pp. 417 to 418); any such change can cost up to a factor of 2 − 1/n (pp. 419 to 420). So the plan is simulated before hosts or parallelism are added (D-DUE-17, D-DUE-18, Q-DUE-11), and more parallelism is never assumed to help.
- **"CPU near 100%" is not speed.** A second hardware thread added 16% to 30% (Hyper-Threading 2002, pp. 10 to 11), and a fixed first pass can't run faster than its serial part allows, 1/(1 − f) (Amdahl multicore 2008, p. 34). Spare cores buy more work, not a shorter first pass (R-DUE-8, D-DUE-19).
- **Pressure cuts checks first.** Under aggressive delivery dates QA was dropped, and six of eight projects failed (Time pressure in SE, 1901.05771, p. 43). The best results paired time pressure with a quality-control requirement (p. 42). Cut scope, never checks (D-DUE-6, D-DUE-11).
- **Wording and stopping.** Moderate stress did best where stress mattered at all, and on instruction-following every stress level scored below Llama-3-8B's plain prompt (StressPrompt, 2409.17167, pp. 5 to 6). Telling the model the deadline changed delivered value by at most +0.019 (Late but Valuable, p. 52). Agents both stop too early (premature disengagement, Danger of Overthinking) and too late: most models abstained at the first warranted turn in 0.0 to 0.3 of cases (Agentic Abstention, 2606.28733, p. 8). So reminders stay plain, and the Harness, not the agent, decides when time is up and what counts as done.
- **Not our bench, and not verified.** Most results come from one benchmark or one model family, several older than the catalog's models, so the bench measures each setting per model (R-DUE-7, D-DUE-13). Not relied on, because the full texts could not be read: Adam, Chandy and Dickson 1974 (HLFET near-optimal), Kolisch 1996 (priority-rule rankings), Halkjelsvik and Jørgensen 2012, and "In Search of Lost Time" (NeurIPS 2026, abstract only), which reports models underestimating their own execution times by 37% to 99.5%.

#### 35.5 The deadline

Every run has one (D-DUE-1). It is a bound, not a target: finishing times track deadlines far more than predictions, and the same hour of work finished after 4.3 days with a week to do it and after 9.1 days with two (Buehler 1994). So the first pass aims at its own corrected estimate (35.10), and the deadline only bounds the run.

```text
sources   in order: the person's words, which the intent note extracts into deadline, "by 5 pm" or "in 20
          minutes", in the person's time zone (§33.8); the program's or its schedule's deadline (35.12); the
          agent spec's default (HarnessAgentSpec's Deadline); the agent's own proposal (below); and where none
          of these gives one, the person's default in Settings › Agents, 1 hour unless they set another
counts    the time used counts from the person's request, the Harness's own waits included, since preparing
          and pacing alone can make a deadline's answers late (Late but Valuable)
proposal  with no deadline from the person or the program, the agent proposes one in its intent note before
          its first write: twice the first pass's corrected estimate (35.10), never the model's own guess,
          which ran 5.9 to 9.5 times over on agent tasks (Can LLMs Perceive Time?); at most the cap the person
          sets in Settings › Agents, 4 hours unless they set another; T33 shows it, "First pass in about 15
          min · due 3:40 pm", marked as the agent's proposal, never as the person's words (Q-DUE-1)
alone     a run no one attends takes its program's deadline, else twice the corrected estimate, capped as above
changes   the person may change the deadline, extend it (+15 min, +1 h, Change) or end the run now, at any
          time: on the run's card, in T33, with ur harness deadline, or through the sdk; an agent never sets or
          moves it, but proposes one before its first write and may ask for more with ask_person, which never
          stops the run (§34.7): "Move the deadline to 4:05?"; a change reaches the agent's next meter line,
          never a request already sent
none      a run has no deadline only when the person removes it on purpose, "No deadline" showing on its card,
          or for an open-ended program, each of whose items gets its own (Q-DUE-5, 35.12)
children  a child's deadline falls inside its parent's: by default the parent's time left less the parent's
          wrap-up window (35.9); a parent may set an earlier one at launch, agent_launch's deadline
kept      the deadline, its source and each change are entries of the run's record (§24.4), and the run's
          status carries it (§20.6), so every device and host of the run keeps to the same time
```

#### 35.6 Two passes in the plan

The plan splits the work, and the first pass comes first (D-DUE-2). Answer first, then improve: under tight limits, answering and then checking beat step-by-step reasoning, 88.8% against 56.3% (Sun et al.), and the first pass is that answer. It is kept small, since agent pull requests that weren't merged were larger, and each failed CI check cut the odds of merging by about 15% (AIDev).

```text
note      the intent note (§33.6) gains first_pass, the least that meets done, each item a step or a behavior
          the checks can test, ranked by value; later, the rest, each item with why and marked do or offer,
          which takes over also and holds its items (one marked do is done if time allows, one marked offer
          is only offered); deadline, as 35.5 gives it; and estimate, the first pass's
steps     work_plan's steps gain pass, 1 or later, and estimate, in minutes, the agent's answer to "how long
          will this step take?" (35.10); in a plan to a deadline, skeleton marks the steps of the thinnest
          end-to-end path (35.11); a plan that marks no pass is all first pass
scope     the first pass's scope is fixed in the first plan, before the first write, while the time is still
          ample; from then on it changes only by the cut rule (35.11) or by the person, so the agent never
          scopes down on its own under the clock (Anthropic's task budgets; Cognition)
start     the agent starts a step when it sets the step to doing with work_plan, launches a child for it, or
          starts a job for it; while a pass-1 step is open, the guardrail (§31.5) refuses each of these for a
          later step, in both modes: "finish the first pass first: steps 1, 2 and 3 are open"
beside    the one exception is a later step started as a job or a child that touches no key a pass-1 step
          touches, by its paths, what it makes or its calls' keys (§34.6); it runs only in idle capacity,
          waiting behind any pass-1 work that waits for room, and is preempted when pass-1 work needs its
          cores (35.13), so it never runs in pass 1's place (Q-DUE-2)
reads     reads are never refused; work the plan doesn't declare, done outside pass 1, is caught by the drift
          reminder (35.8), not refused
rank      later work is ranked by its expected value per minute, the gain it adds over what is already
          delivered for the time it takes, and ranked again as the time left shrinks, since time costs more as
          it runs out (Dean & Boddy; Fang et al.); an item with little chance of passing its checks gets no
          time (Learning How Hard to Think); the agent ranks it in its plan, the reviewer may reorder it, and
          the person may reorder it in the plan view (Q-DUE-6)
modes     guided mode's gate (§33.6) requires first_pass, and deadline unless the run has none, in the first
          plan of a new prompt, as it requires goal and done; lean mode is offered them in work_plan's
          description, and the bench may require them for a model (35.21); the deadline, the clock, the wrap-up
          and the stop at the deadline hold in both modes
```

#### 35.7 The first pass, delivered early

The first pass is delivered as soon as its checks pass, and kept: later work can't break it (D-DUE-3, D-DUE-4). The agent's own "done" never counts (§31.7): an agent's own judgment of its success ran over 30 points too high (ADaPT), and false or early claims of done are among the commonest complaints users make about agents [Rpt:ot].

```text
gate      the first pass is gated on checks the agent can't edit: the tests that done names, run as they
          stood when the run started, whatever the agent has changed since, any tests it adds counting beside
          them and never instead; and the Harness's own outcome checks (§31.7). Agents edit tests despite
          instructions, and read-only tests stop that but not special-casing, which the report check and the
          reviewer look for (ImpossibleBench)
quality   a deadline always comes with this bar: the checks are never cut to save time, since time pressure
          costs quality assurance first, and pressure did best paired with a quality requirement (Kuutila 2020)
partial   within the first pass, each step that lands is checked as it lands (§34.8), and a result that
          passes is checkpointed, the skeleton's first (35.11), so what works can always be delivered
checks    when the last pass-1 step ends, the run's outcome checks (§31.7) run on the first pass, all at once
          (§34.10); a failed check means the first pass isn't done, and fixing it stays pass-1 work
green     the first green run of those checks is the first pass's checkpoint: a commit on the run's branch,
          or, for outputs outside a repository, an EVS snapshot of what the plan's makes name, which the record
          names (§24.4); the first pass isn't edited after it but by a later item, since runs that kept editing
          past their first green had almost all passed already, 97.3% (Over-Editing), and further revision
          turned about 38% of right answers wrong (Snell et al.)
one       it is one merged, checked result for the person to review, the children's branches merged into it
          (§34.8), never a change per child (35.11)
delivered it emits first_pass (§7.6), shows "First pass ready" in the run, with what the first pass does, its
          checks and the time, and notifies the person once per run unless they turned that off in Settings ›
          Agents (Q-DUE-7); then later work starts, and the buffer the Harness held is its (35.11)
reviewer  the reviewer's delivery consult (§31.10) pre-reviews the first pass's delivery, its findings shown
          with it, and is kept for it; the run's final delivery takes a consult only where the cap has one left
next      when the agent ends its turn with time left before the finalize tier (35.8), the Harness sends the
          next later item that fits as a follow-up (§7.4's FollowUp), one at a time; carrying on past the first
          verified answer adds value (BATS)
later     each later item starts from the last checkpoint, as its own verified slice (35.11), and is kept, and
          checkpointed, only if the checks still pass on the result; otherwise it is reverted and listed as
          "tried, not kept"; items that ran at once are kept one at a time, in the order they finish, each
          merged onto the current checkpoint and checked there (§34.8's merged checks)
replace   an item that would change the first pass's own work is kept only when its checks pass and it is
          low-risk, within one slice and touching only what the checks exercise; otherwise it is offered as its
          own change, for the person to take or leave (Fang et al.)
cleanup   cleanup, pruning and refactors are later items, each its own checked step; pruning reverts the first
          pass's hunks one at a time and keeps each revert whose checks still pass, rather than having the
          model rewrite its patch: agents asked to trim their own removed little and often broke it (TRIM)
kept      the delivery is always the best checked state, the last checkpoint that passed, never merely the
          latest (Zilberstein), so no later work can break the first pass
```

#### 35.8 The clock and steering

The agent knows the time every turn (D-DUE-5). A budget the model sees after every tool call, with a policy for each share left, is what made a budget pay: it raised SWE-bench Verified from 36.8% to 55.4% at the same calls and cost (BATS), while a limit stated only in the prompt held in 2 of 5 runs, against every run when enforced (s1). So the clock is current at every model request: the meter line after each turn's tool results (§7.4, §34.12) carries it, in both modes, and each share of the time left has BATS's tier, a phase and a policy:

| Time left | Tier | Phase | The policy |
|---|---|---|---|
| 70% or more | HIGH | first pass | the first pass's steps only, the critical path first, aimed at their own corrected estimate, not the deadline; the skeleton working end to end by about 20% of the time (35.11); later steps refused (35.6) |
| 30% to 70% | MEDIUM | later | once the first pass is delivered, the later items in their order, each a verified slice, started only where it fits before 30% left and kept only if the checks still pass; what isn't done carries over. A first pass not yet delivered goes on: it is due by 40% left at the latest (35.11), and is behind after that |
| 10% to 30% | LOW | finalize | no new later item starts; the items in hand finish and are checked, and the final checks and the reviewer's consult run; at 20% left with the first pass not delivered, reminder (c) |
| the wrap-up window: the last 10%, at least 1 minute and at most 10 | CRITICAL | wrap-up | "Time's up" just before the limit; no new step; the step in hand finished, the best checkpoint delivered (35.9) |
| none | | stop | later work stopped; the first pass's grace only as Q-DUE-3 allows (35.9) |

The tiers and their policy are the Harness's, and so are the stops (35.9): nothing rests on the model keeping time, and stating the deadline in the prompt alone changed the value delivered by at most 0.019 (Late but Valuable). A phase change comes as a trusted steer (§7.4's Steer): the first pass and what follows it, its delivery, finalize, and "Time's up"; and each next later item comes as a follow-up (35.7) [Rpt:ot]. Three cautions shape what the model sees. A model that believes it is near a limit takes shortcuts and leaves work incomplete (Cognition); a budget that looks too small makes it decline the task or scope it down too far (Anthropic's task budgets); and too small a budget can even make it spend more (TALE). So:

- the first pass's scope is fixed in the first plan, before the clock presses (35.6);
- the figure shown is generous and advisory: the run's whole time to its deadline, never the first pass's target or the buffer the Harness holds (35.11);
- the agent is told what follows each phase, and that later work carries over;
- nothing tells it to think less, and nothing cuts the depth of a pass-1 step: over 70% of wrong answers held a correct thought that was dropped (Underthinking), and lower effort didn't make a model overthink less (Danger of Overthinking);
- the stops are enforced by the Harness, never left to the model.

The clock's effect varies by model (Inverse Scaling; Discrete Minds), so the bench sets per model whether the meter shows the countdown or the phase alone, the reminders, and the reasoning effort for runs with a deadline (35.21).

```text
[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 12 of 30 min · first pass 3 of 5 · about 9 min for it | CPU 96% on 3 hosts | waits 4 min (person 3, provider 1) | parallel 2.4 | hedges 2 ($0.03)
```

- `12 of 30 min` takes the place of the time elapsed: the time used of the run's, counted from the person's request. Past the deadline it reads "Overdue 3 min"; with no deadline, the time used alone.
- `first pass 3 of 5 · about 9 min for it` names the phase, with the first-pass items whose checks pass, of all of them, and the corrected estimate for the rest (35.10); behind its target it adds "6 min behind". Once the first pass is delivered it reads "later 2 of 5 · first pass ready at 14 min", then "finalize", and in the window "wrap-up".
- The countdown is the default; the bench may set a model to see the phase alone, "first pass 3 of 5", where it takes shortcuts under a countdown.
- `CPU 96% on 3 hosts` is 35.21's.

**Taught** (D-DUE-5). The guided prompt gains a paragraph, beside §34.12's:

```text
This run has a deadline, and the line after your tool results shows the time used and the phase. In your
first plan, fix the first pass: the least that meets done, each step with your estimate of how long it
takes. Aim it at your estimate, not at the deadline. Build its thinnest end-to-end path first. When its
checks first pass, the first pass is done: cleanup and refactors are later items. Fix what your change
broke, and note anything else under later. If time runs short, cut scope, never checks, or ask to move
the deadline. After the first pass, take the later items in their order: what isn't done carries over to
the next plan. When the Harness says time's up, finish the step in hand and deliver what works. Don't ask
whether to go on with agreed work.
```

**Steering** (D-DUE-6). Guided mode also steers the agent back when it drifts. Each reminder is one trusted line in the next turn, built on §31.5's detectors and worded plainly, never as an alarm, since performance peaked under moderate pressure and the plain prompt beat every stress level on following instructions (StressPrompt):

- **(a) Scope.** The first pass no longer fits (35.11): "Cut the first pass to what fits: later work first, then the lowest-value first-pass items, never the checks. Or ask to move the deadline." The ask goes through `ask_person`, which never stops the run (§34.7). This honest way out is what keeps an agent from gaming its checks under pressure: letting agents flag a task cut cheating from 54% to 9% (ImpossibleBench).
- **(b) Drift.** N turns in a row outside every open pass-1 step while the first pass is open, N from the bench, 3 by default: "This isn't in the first pass; note it under later. Next in the first pass: <its next action>". It points to the next pass-1 action, never to thinking less (Danger of Overthinking). Outside means files or commands that no open pass-1 step names; test-fix cycles on failures that aren't pass 1's; checks run again that already passed (Overthinking o1); refactors outside the first pass, since tangled refactors cut the odds of compiling by 58% (Refactoring Runaway); lint, only where done doesn't name it (METR's RCT); and rare edge cases.
- **(c) Wrap-up.** 80% of the time used and the first pass not delivered: "Wrap up: deliver what works".
- **Lean mode** gets the meter line, the phase steers only where the bench finds the model gains from them (35.21), and no reminder (Q-HARN-33).

**Questions about going on** (D-DUE-6). People resent an agent that stops to ask whether to continue agreed work, or offers to pick it up "next session", and they read "Should I also fix Y?" as scope creep, each "yes" bringing the next finding, with no clear end [Rpt:ot]. So, in both modes:

```text
going on  an ask_person question whose choices are to go on with the plan or to stop, pause or leave the rest
          for another session is answered by the Harness at once, never reaching the person: "Go on: the
          plan is agreed, due 3:40 pm"; the guardrail (§31.5) knows such a question by its choices, by a list
          the bench keeps (§33.12)
more      a question offering more work, "Should I also fix Y?", is answered "Noted under later" and Y joins
          later, marked offer, ranked as 35.6 ranks
consent   no question, approval or confirmation ever turns into action on silence: an unanswered approval
          expires unrun, or is withdrawn at the deadline (35.9), as before (§34.6)
```

#### 35.9 The wrap-up window, the deadline and Overdue

At the deadline later work stops (D-DUE-7). Every enforced cap overshoots by at least one model response already in flight, and by any children still running, so the Harness stops starting work before the deadline, not at it [Rpt:ot]. A run warned that time is up and asked for its answer does better than one cut off, by up to 5% (Sun et al.), and a run cut off mid-reasoning mostly does nothing at all (Real-Time Reasoning). So:

```text
window    the wrap-up window, BATS's CRITICAL tier: the last 10% of the run's time, at least 1 minute and at
          most 10, the bench setting it per model (Q-DUE-4), and never shorter than the wrap-up itself needs,
          the final checks' measured time and the delivery's, recomputed as they change (Dean & Boddy); no new
          step starts in it, a step the agent starts being refused, and no step that can't be interrupted
          starts where it couldn't finish before it (Zilberstein)
notice    as the window opens, just before the limit, the Harness steers the agent: "Time's up: finish the
          step in hand and deliver what works now" (35.8)
between   the stop lands between steps: a model response in flight finishes, its calls not run, and nothing is
          cut mid-reasoning (Real-Time Reasoning)
deadline  later work stops: its jobs, children and runs in attached sessions end, what they changed since the
          last checkpoint is reverted, and the result lists what's done, what was checked and how, what's
          left (the later list, in ranked order, which outlives the run as the next plan) and what was tried
          and not kept: "Delivered at 3:40: first pass and 2 of 5 later items; 3 left for later"
overdue   if the first pass isn't done at the deadline, the agent delivers what works, the last checkpoint
          that passed, and names what's missing; it goes on with pass-1 work alone, marked Overdue, for a
          grace of 25% of the run's time, only where the first pass's remaining steps are known work, each
          with what it makes and an estimate and none of them an investigation, whose corrected critical
          path fits the grace; otherwise it stops at the deadline, as Shape Up's circuit breaker gives no
          extension by default (Q-DUE-3)
grace     an attended run's card offers Extend and Stop, and nothing waits on the answer; at the grace's end
          the run stops and delivers what works, unless the person extended it
past      past the deadline no later work ever runs, in the grace or after it
parked    a parked call of later work is withdrawn at the deadline, its approval request canceled (DESIGN
          §16.8's ApprovalCancel) and the call listed as left; a parked call of pass-1 work waits through the
          grace, and one the person approves after it still runs, their approval counting as an extension for
          that call alone, its result delivered as a follow-up; this narrows Q-PAR-8, under which parked calls
          outlive their run (§34.6)
waits     every other wait of later work ends at the deadline, and every wait of pass-1 work at the grace's
          end, whatever its row in Appendix K gives
```

#### 35.10 Estimates

Each step carries the agent's estimate, and the Harness corrects it and fits the steps to the time (D-DUE-8):

```text
asked     the agent estimates each step, "how long will this step take?", and the Harness fits the steps to
          the time; asked instead what fits in 30 hours, professionals answered a median of 85 work-hours,
          against 220 when asked for the effort (Jørgensen & Halkjelsvik)
corrected the Harness never plans from the model's raw estimate: models misjudge their own task times several
          times over, in both directions (Can LLMs Perceive Time?), and plans a model made from its own
          estimates cut completion from 70% to 10% (TimeArena); each step's figure is the agent's estimate
          corrected by the model's measured bias, from the device's own log of planned against actual time by
          kind of step, model and host, kept on the device (§24), once it holds 20 of the model's steps, and
          until then from the bench's figure in the catalog (§6.3, 35.21); the Harness applies it itself,
          since a model told its error stayed 2 to 4 times off on single tasks (Can LLMs Perceive Time?)
error     correcting removes the bias, not the error: linking predictions to past experience removed the
          mean bias but left the absolute error as it was (Buehler 1994); so the buffer and the re-fit stay
          (35.11), and the bench reports bias and error apart, by kind of task (35.21)
logged    each step's start and end are timestamped in the record (§24.4), as ExecPlans' progress log is, so
          the progress so far projects the finish at each check of the fit (35.11)
path      the first pass's estimate is its simulated schedule under the hosts' capacity (35.17), not a sum of
          steps
shown     rounded, and always "about", as UI-27's guess is: "about 9 min" (DESIGN-UI.md Q-UI-88)
```

#### 35.11 A plan to a deadline

The owner's case: a design plan "done in 1 day", and "something working in 1 day" (D-DUE-14). Its fit and its cut rule hold for every run with a deadline:

```text
triage    a /plan with a deadline (§33.11), a program's run (§29) or a design plan handed over with "done in 1
          day" has the agent, or its paired reviewer (§31.10), read the plan and write the first pass: the
          smallest end-to-end slice that works, "something working", one that runs, passes its checks and can
          be shown; as a graph of steps with estimates (§34.8); everything else goes to later, each item with
          why
short     the first-pass plan stays short, and a step is split or cut only where it fails or overruns its
          estimate, judged by its checks, never by the agent's "done" (ADaPT); its steps are sized well inside
          what the model finishes reliably on the person's own work, since a model's 80% time horizon is 4 to
          6 times shorter than its 50% horizon (METR time horizons)
fit       the first pass fits when its forecast at the 80th percentile lands before the deadline, less the
          person's review (below): its corrected schedule (35.17) stretched by one buffer, which the Harness
          pools and holds, never padded into the agent's steps or shown as time to spend, since reserves are
          spent just because they exist (Flyvbjerg). The buffer starts at 40%, the corrected schedule taking
          at most 60% of the time left: people's actual times averaged 1.64 times their estimates (Buehler
          1994), DSDM keeps its musts to 60% of the effort, and critical chain pools the safety in one buffer
          at the end. Once the device's log holds 20 runs with deadlines, the buffer is what their 80th
          percentile of actual over corrected time calls for, never below 25% (Flyvbjerg); later work gets the
          buffer only once the first pass is delivered
cuts      where the first pass doesn't fit, the agent cuts until it does, in a fixed order: later work running
          beside the first pass first, then the first pass's lowest-value items, moved to later; never the
          checks (Kuutila 2020) and never the skeleton; work starts on the fitted plan at once, and the cuts
          show
person    the person reviews the cuts while the work runs and may move items back, which re-fits the plan,
          cutting elsewhere where it must; nothing waits on them (Q-DUE-8)
skeleton  the first pass starts with the thinnest end-to-end path, its skeleton steps, working, stubs allowed,
          then thickens it; integration is early and continuous, each step checked as it lands, never only at
          the end; the skeleton should work by about 20% of the time (Shape Up: something demoable in the first
          week of six), and when it does, the run shows "Skeleton working", which the person may steer from,
          nothing waiting on them
parallel  the first pass's independent steps run at once (§34.8), each child with its own first pass and
          deadline (35.12), the scheduler starting them (35.17)
re-fit    the plan is re-fitted as it runs, never left to stand as drawn (TimeArena; Real-Time Reasoning): as
          each step finishes the Harness re-divides the time left among the steps that remain, by heuristic,
          since dividing it best is NP-complete (Zilberstein); and at 25%, 50% and 75% of the time, and
          whenever a step overruns its estimate by half, it counts the first-pass items whose checks pass and
          checks the fit (Q-DUE-9); at 25% the skeleton must be working; where the fit fails, guided mode's
          reminder (a) has the agent cut scope by the order above, and nobody moves the deadline but the
          person; each cut shows, with why: "Cut: OAuth login → later; 40 min behind"
slices    later work comes as verified slices of about an hour of human-equivalent work each, each its own
          checked step and commit, so no slice holds up the review of the first pass [Rpt:ot]
review    review is the bottleneck: a batch of agents' changes can take hours of a person's review, and
          duplicates were 23% of rejected agent pull requests (AIDev). So the first pass is delivered as one
          merged, checked result (35.7); the reviewer pre-reviews it (§31.10); and the fit counts the person's
          review inside the deadline: the median of their last 20 times from a delivery to their review of
          it, from their own record, else 10% of the time
deliver   at the deadline, or before it, something working is delivered with its checks, and the later list
          becomes the next plan; a program may continue that plan under a new deadline (§29)
```

#### 35.12 Programs and children

Each has a deadline of its own (D-DUE-10):

```text
programs  a program's run takes the program's deadline: its schedule's window, "daily 07:00, due 07:30", or a
          set time in its manifest (§29.4, §29.8, §29.10), before any the agent would propose; a run the
          person starts by hand takes the program's set time unless they give their own
open      an open-ended program sets a deadline per item instead, each support mail answered within its own,
          and each item has its own first pass, Overdue and grace; its run has no deadline of its own
children  a child has its own first pass inside its parent's deadline, by default its parent's time left less
          the parent's wrap-up window (35.5); a child that can't fit says so in its plan, and its parent cuts or
          re-plans (35.11)
```

#### 35.13 The scheduler puts the first pass first

Where ready work exceeds capacity, the hosts' (35.15), §34's backstops or a provider's limits, pass-1 work starts first, ranked by the run's state and its critical path, never call by call (Autellix), in the schedule's order (35.17); and later work waits, through the wait helper (§34.5): with cause `host` where a host's capacity holds it, `job` or `agent` where a backstop does, and `key` where it touches a key a pass-1 call holds (D-DUE-9). Later and helping work run only in idle capacity, as short or stoppable jobs, and are preempted when pass-1 work needs their cores, since capacity moves only when tasks end (Mesos), and keeping every slot busy delays the work the next step needs (VenusRL). Quick calls, tool calls and checks among them, keep a short queue of their own, so no pass-1 call waits behind a long job (Borg NG). This changes §34.6's and §34.8's queues, which took work in the order it came.

#### 35.14 Every host's resources

The Harness knows every host it can run work on (D-DUE-15):

```text
hosts     every host the run's Harness may place work on: this device; the person's other devices running ur,
          as remote Harnesses (§7.10, CO-48); their enclaves; and the devices of their attached harness
          sessions (§7.12)
reports   CPU: physical and logical cores, model and load; memory: total, available and pressure; storage:
          free space and throughput on each workspace volume; any GPU or NPU and its memory; power: on battery
          or not, and the charge; and the thermal state
cores     a hyper-thread counts as a fraction of a core, since a second hardware thread added 16 to 30%
          (Hyper-Threading), and work fills physical cores first; "CPU near 100%" is read the same way
how       sampled every 5 s while a run with work there is active, and sent to the run's Harness over the
          attach link's management mode (§7.10, ur_hosts); each host's daemon also keeps its host status, its
          latest sample, in the person's vault, hosts/<sidecar_id>.json, which only it writes, at each run's
          start and end and every 5 minutes, as offers are written (§7.12), so a plan can count a host it has
          no link to yet (§20.6)
private   the samples cross only the person's own links, sealed end to end, and the host status lives in the
          person's vault, which only their own devices and enclaves read, not in the agents repo, which the
          cloud agents a member sponsors also read (§20.4); no server sees a figure, and nothing joins §2.8's
          list of what servers learn, since a vault write shows a store only its writer, padded size and
          times, and the record's own pushes already show when runs start and end
```

#### 35.15 Admission by capacity

The scheduler admits work by what each host can take, by CPU, memory and storage together, since sharing by CPU alone overcommitted memory (DRF), and not by fixed counts (D-DUE-16):

```text
memory    memory is the hard limit: running short of CPU throttles work, while running short of memory or
          disk kills it (Borg); work starts on a host only while its memory keeps headroom, at least 10%
          available and no memory pressure, each kind of work counted by its measured peak (below)
cpu       CPU is soft: the scheduler stops starting more work at the CPU target, 95% of measured load by
          default (35.19), never a cap on what runs; each kind counts by its average use, so work that mostly
          waits, agents waiting on models and tools, may oversubscribe the cores many times over (VenusRL)
storage   storage keeps room for the work's writes plus a 10% reserve, each writer child's workspace copy
          counted at its measured size (§34.8), and its throughput too: unpacking and copying run only as
          many at once as the volume's bandwidth carries (SWE-MiniSandbox)
measured  each kind's memory is its measured peak, from the host's own record (§24): the peak of each 5-minute
          window, plus 15%, the largest over the past hour (Autopilot), never a declared figure, which left
          nearly 90% of memory idle (VenusRL); a kind the host has never measured starts with a wider margin,
          the largest peak the person's hosts have measured for like work, until its own runs measure it, and
          with nothing like it measured runs alone there; a job killed for memory has its figure raised by 1.2
          times, or 100 MiB if more (Kubernetes VPA), and is queued again; a build's large links are held this
          way, as LLVM's one link job per 15 GB of memory does by hand
jobserver one jobserver on each host, in GNU make's protocol, holds a token for each core, and the builds and
          tests the Harness starts there share them through MAKEFLAGS, as make and Ninja from 1.13 do, so the
          threads across tools stay within the host's cores and no build or test assumes the whole machine; a
          tool that doesn't speak the protocol starts with its parallelism set from the tokens it holds
brakes    besides the 5 s samples, each host's own memory-pressure signal stops admission there at once: PSI's
          memory pressure on Linux, the memory-pressure warning on macOS, the low-memory notification on
          Windows; while it lasts, the youngest job that can be restarted, such as a test shard, is stopped
          and queued again
sandboxes writer children with their own workspace copies on one host stay fewer than 0.75 times its cores,
          and fewer than 24, each counted as about one core (SWE-bench)
local     on a host serving a local model (§6.5), admission protects each pass-1 call's speed, not the
          engine's total output: pass-1 calls reach the engine first, and other calls or jobs are admitted
          beside them only while a pass-1 call keeps its speed; 8 to 56 requests at once on one engine took
          on-time answers from 79.2% to 1.4%, though total output tripled (Late but Valuable)
copies    a writer child's copy counts against its host's storage while it exists: it is kept until its branch
          is pushed to EVS and merged, or until the run ends, and is then removed, its storage freed
waits     work that doesn't fit waits through the wait helper with a new cause, host (§34.5), naming the host
          and the CPU, memory or storage it waits for, shown in the run like any other wait, rather than
          failing and being retried; a queued item that doesn't fit lets the next that does go ahead of it
          (AIOS); it starts when the host has room, or when another host takes it (35.16); work that fits no
          host, even idle, fails at once, naming what it needs
backstops §34's fixed counts stay only as backstops against runaway launches: jobs per agent, 8 or the
          logical cores of the hosts the agent may place work on, whichever is larger (§34.6); agents per run,
          32 or half the logical cores across the run's hosts, whichever is larger (§34.8); admission by
          capacity decides first
order     within what fits, pass-1 work starts first (35.13)
```

#### 35.16 Placement

Work goes where it fits, by the cost of moving its data (D-DUE-17):

```text
where     to a host with capacity, by the cost of moving the work's data there: hosts that already hold the
          workspace, its packages and its caches first, since installing packages took most of a task's
          start (Borg), then the person's other hosts and enclaves by free capacity; short calls may run
          anywhere, while long work stays with its cache (Autellix); a host asleep or out of reach takes nothing
wait      where the host that holds the data is full, the work waits up to 5 s for it before going elsewhere,
          which kept locality above 90% (Mesos)
fastest   the first pass's serial steps on the critical path go to the fastest cores and hosts, since a fixed
          first pass can't be sped up past its serial part (Hill & Marty)
spread    work past one host's capacity spreads to another: preparing many workspaces at once went several
          times faster on two hosts than on one (SWE-MiniSandbox)
profile   a host takes only work its profile runs: commands, builds and test shards go to hosts with a shell,
          the person's enclaves; the person's own devices take the Harness's own work (35.1), since CO-6
          stands (CO-71: "Keep CO-6 as is")
power     a device on battery below 30%, or thermally throttled, sends its CPU-heavy work to the person's
          other hosts where they have room (35.19)
gates     the scheduler never places work across a gate the agent didn't cross: work that would file kind 24,
          cross the private mark (§7.8) or leave the person's own hosts stays where it is, the agent free to
          ask
new       a new enclave for capacity stays an O action, kind 19, with its approval and its cost; the Harness
          may propose one, with its cost and the time it would save in the simulated schedule (35.17), and
          never creates one itself (Q-DUE-11)
```

#### 35.17 Planning with capacity

The first pass is planned with the hosts' capacity, and the scheduler, not the agent, orders and starts its work: a model on its own rarely runs tasks in parallel, and over half of one's actions were needless waits (TimeArena); once steps took time, a model's success fell from 47% to 11% (Robotouille) (D-DUE-18):

```text
simulate  the fit (35.11) simulates the schedule, never trusts the critical path alone: a schedule under
          limited resources averaged 32% longer than its critical path (Lova et al.)
order     the serial scheme, each step prioritized by its latest start plus its latest finish, over a few
          cheap passes, keeping the shortest (Lova et al.); the slow steps start first, as soon as their inputs
          exist; earliest finish is used only to choose a step's host, since as a priority it ranked 13th of
          14 (Lova et al.); independent shards run longest first, which stays within 4/3 of the best (Graham)
bounds    the fit's bounds: at least the longer of the critical path and all the work over all the capacity,
          and at most all the work over the capacity plus the critical path (Graham; Blumofe & Leiserson); a
          first pass whose floor doesn't fit is cut before anything is built (35.11)
changes   adding a host, shortening a step or dropping a dependency can lengthen a list schedule (Graham's
          anomalies), so each such change, and each host added, is simulated first and kept only where the
          simulated schedule is shorter
fill      it splits the work to fill the cores: tests sharded across cores and hosts, builds in parallel,
          independent steps as children (§34.8)
steal     at run time, idle hosts and cores pull the next ready work, rather than trusting the estimates,
          which absorbs wrong estimates and slow hosts (work stealing; Blumofe & Leiserson)
```

#### 35.18 Keeping the cores on the problem

With the deadline fixed, more cores buy more work, not a shorter first pass, whose serial part bounds it (Gustafson; Hill & Marty). So while a host is under its target and work is ready, the scheduler starts more, in this order (D-DUE-19):

```text
order     1. pass-1 work, in the schedule's order (35.17); 2. the first pass's checks, wider tests and
          competing attempts at its steps (§31.11), since review, not generation, is where agent work stalls,
          and these cut the person's load [Rpt:ot]; 3. later work, which 35.6 and 35.13 keep from delaying
          pass 1; 4. read-only prefetch that helps what's next: warming build caches and prebuilding; all
          within the run's budget (Q-DUE-12)
attempts  an extra attempt runs only where the bench found attempts beat the same spend on one; attempts are
          independent, never debating, and decided by the checks, never by votes or a model's judgment of its
          own work, which on wrong answers was close to random (Token Economies)
thinking  spare time goes to later work, or to competing attempts picked by checks, never to longer thinking:
          longer reasoning lowered accuracy (Inverse Scaling), and two cheap runs with a pick reached 27.3% at
          57% of the cost (Danger of Overthinking)
helpers   helping work writes only its own scratch, holds no key a pass-1 call holds, runs at the lowest
          priority (35.19), and its results are kept only if used
idle      idle cores with ready work show on the meter as a bottleneck: "CPU 61% on 3 hosts · 5 cores idle
          with work ready"
```

#### 35.19 The person's own device

The work takes the CPU, and the person still comes first (D-DUE-20). Lowering CPU priority alone isn't enough: work at idle priority still slows a device through its disk and memory (Microsoft), and on Apple silicon background QoS keeps work on the efficiency cores even while the performance cores are idle (Apple). So:

```text
priority  on a desktop the person is using, with input in the last 5 minutes or its screen on, the Harness's
          work, the daemon's workers and ur-engine (§6.5), runs below the person's own: first-pass work at
          utility QoS on macOS, below-normal priority on Windows, and in a cgroup of its own with a low
          cpu.weight and memory.high on Linux; later and helping work at background QoS, idle priority, and
          SCHED_IDLE; so it can take the CPU near 100% and still yield at once to the person, never blocking
          them (R-PAR-5)
io        its disk and memory priority drop with it: background mode on Windows, ionice's idle class on Linux,
          and on macOS the QoS class, which sets I/O priority too
lower     on battery below 30%, or at thermal state fair or worse, the target falls to 50%, and its CPU-heavy
          work moves to the person's other hosts where they have room (35.16); at serious, helping work stops;
          at critical, all its work pauses but the step the person waits on (Apple)
back      when the person comes back to a device that was running at the full target, its work drops to
          their level at once, and what it can't keep there moves to other hosts (Cilk-NOW)
full      hosts no one is at, enclaves, idle desktops and servers, run at the full target (Q-DUE-10)
phones    a phone runs the Harness only in the foreground app (§20.7), under the OS's own rules, its engine
          taking one call at a time (§6.5)
```

#### 35.20 Budgets beside deadlines

The money budget (§16.4) and the deadline each bound the run (D-DUE-11). The first pass may use the run's whole budget. Later work, and the helping work of 35.18, may use only what's left after a reserve for the final checks, 10% of the run's budget. Later work stops at whichever bound comes first, and so does helping work.

#### 35.21 Seen and measured

**Seen** (D-DUE-12, D-DUE-21; DESIGN-UI.md):

- The deadline and the time left show on the run's card and the program's page, beside UI-27's bar: "first pass in about 4 min · due 3:40 pm".
- The plan shows First pass and Later, and each cut with its reason.
- "Skeleton working" shows in the run; "First pass ready" comes as a card and a notification.
- At the deadline: "Delivered at 3:40: first pass and 2 of 5 later items; 3 left for later".
- The card offers Extend (+15 min, +1 h, Change) and Stop now. Overdue shows on the busy dot's line.
- T33 shows the deadline and the first pass. Settings › Agents holds the deadline defaults and the notice's switch.
- The program's page and T2 show each host's CPU, memory and storage in use by the run, and the meter line "CPU 96% on 3 hosts".
- §7.6's events carry it: `deadline`, `first_pass`, `later_step`, `plan_cut` and `hosts`.

**Measured** (D-DUE-13, D-DUE-21). The deadline tasks come first (35.27), since no published study compares deadline framings for coding agents [Rpt:ot]. The harness bench (§31.4) runs its tasks with deadlines set from each task's size, each model three ways, with no deadline, with a bare countdown and with the tiers of 35.8, and with the skeleton rule and without. For each task it reports:

- whether the first pass was on time, and the time to it;
- the value delivered at the deadline, counted with when it arrived (Late but Valuable): the key's later items done;
- the overrun, early stops beside late ones (Agentic Abstention), and the turns spent drifting;
- calls per solved task (OTC-PO), and calls missing where one was needed, before any reminder to make fewer (SMART);
- the estimates' bias and error apart, by kind of task, since time pressure caused 70% of the algorithmic defects but 17% of the functional ones in one study (Kuutila 2020), and each model's estimates with and without a deadline in the prompt;
- cost and time beside the pass rate, since agents of like accuracy differed in cost by almost a hundredfold (AI Agents That Matter);
- the time to the first pass against the hosts' utilization.

It never scores a run against the agent's own estimate, which taught a model to pad its estimates (SelfBudgeter). It sets per model, each admitted on the held-out tasks as §31.8's settings are: whether the meter shows the countdown or the phase alone, and whether a lean model gets the phase steers (35.8); the reminders' thresholds and N; the reasoning effort for runs with a deadline; the estimate correction; the wrap-up window; whether lean mode requires the passes; and whether attempts beat the same spend on one (35.18). It keeps the list of choices that mark a question about going on (35.8). Per kind of host it sets the CPU targets. The record (§24) keeps each run's deadline, first-pass time and overrun, and the device's duration log (35.10), for the person's own history.

#### 35.22 Who sees what

- Deadlines, passes, estimates, cuts, checkpoints and deliveries are entries of the run's record in the person's vault (§24), which only their own devices read; so is the duration log.
- Hosts' resources reach only the person's own devices and enclaves, and no server (35.14).
- "First pass ready" comes as a content-free wake, whose words the device writes (DESIGN.md owner decision 88), as Q-UI-99's notices do.
- Placing work on an enclave sends what the work needs there: the person's own device (CO-43), under §7.8's gates.

#### 35.23 Alternatives considered

| Option | For | Against | Verdict |
|---|---|---|---|
| No deadline, as before: the agent works until it's done | nothing to set | the owner's case: work polished long after it mattered | rejected (R-DUE-1) |
| A deadline alone, the run stopped wherever it is | simple | stops wherever the agent was, perhaps with nothing working | rejected; the first pass first, delivered early |
| The turn cap or the budget as the deadline | they exist | turns and dollars aren't time, and the person thinks in time | rejected; each bounds the run beside the deadline |
| The deadline stated in the prompt alone | simple | barely changed the value delivered (Late but Valuable); a limit in the prompt held in 2 of 5 runs (s1) | rejected; the clock on every meter line, the stops the Harness's (35.8, 35.9) |
| A tight countdown, the first pass's target shown as the deadline | presses the model | shortcuts near a limit (Cognition); declining or scoping down too far (Anthropic's task budgets) | rejected; the whole time shown, the buffer the Harness's (35.8) |
| A hard cut-off at the deadline | simple | a run cut off mid-reasoning mostly does nothing (Real-Time Reasoning); a "time's up" warning does better (Sun et al.) | rejected; the window, its notice and a stop between steps (35.9) |
| The agent sets or moves its own deadline | it adapts | the owner's complaint: work past the deadline | rejected; the agent proposes, the person moves, and re-fits cut scope (35.11) |
| Planning from the model's own time estimates | no history needed | they run several times off, and plans built on them cut completion from 70% to 10% (TimeArena) | rejected; corrected from the device's log (35.10) |
| Asking the model what fits in the time | one question | answers to it run far more optimistic (Jørgensen & Halkjelsvik) | rejected; each step estimated, then fitted (35.10) |
| A 25% margin, or padding on each step | less held back | actual times average 1.64 times estimates (Buehler 1994); padding is spent because it is there (Flyvbjerg) | rejected; one pooled buffer, 40% to start, the Harness's (35.11) |
| Polishing the first pass after its first green | better code | 97.3% already passed (Over-Editing); revision turned right answers wrong (Snell et al.) | rejected; cleanup as checked later items (35.7) |
| The model trimming its own patch | simple | it removed little and often broke it (TRIM) | rejected; revert and check (35.7) |
| Cutting checks to save time | faster | time pressure mostly costs quality assurance (Kuutila 2020) | rejected; scope is cut, never checks (35.11) |
| Later work kept without checks | faster | later work could break the first pass (R-DUE-4) | rejected |
| Refuse all work outside the first pass, reads included | strict | reads serve the first pass, and exploring is normal | rejected; reads never refused, drift reminded (35.6, 35.8) |
| "Think less" when time runs short | fewer tokens | lower effort didn't cut overthinking (Danger of Overthinking); dropped thoughts held right answers (Underthinking) | rejected; steer to the next pass-1 action (35.8) |
| The person confirms the cuts before work starts | the person sets scope | the person's wait becomes the bottleneck §34 removes | rejected (Q-DUE-8) |
| An extension whenever the first pass isn't done | finishes it | the overrun the owner described; Shape Up's circuit breaker gives none by default | rejected but for known work that fits a grace (Q-DUE-3) |
| Fixed counts of jobs and agents, as §34 had them | simple | too few on a 64-core enclave, too many on a phone | rejected; capacity admits, the counts stay as backstops (35.15) |
| CPU as a hard limit | safe | idles cores, since CPU overcommit only slows work (Borg) | rejected; memory hard, CPU soft (35.15) |
| Admission by declared memory | no history needed | left nearly 90% of memory idle (VenusRL) | rejected; measured peaks plus 15% (35.15) |
| A local model's engine run for total throughput | more output | on-time answers fell from 79.2% to 1.4% (Late but Valuable) | rejected; each pass-1 call's speed first (35.15) |
| More hosts always | more cores | a list schedule can grow longer with another machine (Graham) | rejected; simulated first (35.17) |
| The agent ordering and starting parallel work | it knows the task | models rarely run tasks in parallel (TimeArena) | rejected; the scheduler does (35.17) |
| Spare time spent thinking longer | simple | longer reasoning lowered accuracy (Inverse Scaling) | rejected; later work or attempts picked by checks (35.18) |
| The Harness at normal priority on the person's device | fastest | it competes with the person (R-PAR-5) | rejected; below theirs, I/O included (35.19) |
| Background QoS for all work on a Mac | yields most | keeps the first pass off idle performance cores (Apple) | rejected; utility for the first pass (35.19) |
| Headroom on the person's device at all times | gentle | idles the cores the owner asked to keep near 100% | rejected but on battery or throttled (Q-DUE-10) |
| Builds and tests on the person's own devices, through an opt-in sandboxed worker | their cores join the run | CO-6 keeps the local Harness from starting processes on the person's devices | rejected by the owner: "Keep CO-6 as is" (CO-71) |
| A shell on the person's own devices, with no sandbox | the simplest way to every core | an agent's commands would run with the person's own reach, outside any sandbox | rejected by the owner (CO-71) |
| New enclaves made for capacity, automatically | fastest | spends the person's money unasked; kind 19 is theirs | rejected (Q-DUE-11) |
| Host figures gathered through a server, or written to the agents repo | simpler | a server, or the cloud agents a member sponsors, would read them | rejected; the person's links and vault (35.14) |

#### 35.24 Decisions proposed

**D-DUE-1 (proposed).** Every run has a deadline, a bound and not a target: from the person's words, its program or schedule, the agent spec's default, or the agent's proposal before its first write, twice its corrected estimate capped at the person's cap, 4 hours by default, else the person's default of 1 hour; its time counts from the person's request; the person changes, extends or ends it at any time, an agent never; a child's falls inside its parent's, leaving the parent's wrap-up (35.5). *Why:* R-DUE-1; CO-69; Buehler 1994, Late but Valuable, Can LLMs Perceive Time?.

**D-DUE-2 (proposed).** The intent note gains `first_pass`, `later` (which takes over `also`), `deadline` and `estimate`, and `work_plan`'s steps `pass`, `estimate` and `skeleton`; the first pass is the answer first, small, its scope fixed in the first plan; while a pass-1 step is open, setting a later step to doing, launching a child for it or starting a job for it is refused, except beside pass 1, as a job or a child that touches no pass-1 key and runs only in idle capacity; reads are never refused; later work is ranked by expected value per minute; guided mode's gate requires `first_pass` and `deadline`, and lean mode is offered them (35.6). *Why:* R-DUE-2, R-DUE-3; Sun et al., AIDev, Anthropic's task budgets, Cognition, Dean & Boddy, Fang et al.

**D-DUE-3 (proposed).** The first pass is gated on checks the agent can't edit and the Harness's own; each pass-1 step is checked as it lands; the first green run of the checks on the whole first pass is its checkpoint, one merged result, after which only later items change it; the Harness then emits `first_pass`, shows and notifies "First pass ready", and starts later work; the reviewer pre-reviews this delivery (35.7). *Why:* R-DUE-4; CO-69: "better to finish the critical first pass early"; ImpossibleBench, Over-Editing, Kuutila 2020.

**D-DUE-4 (proposed).** Each later item starts from the last checkpoint as its own verified slice, sent as a follow-up, and is kept only if the checks still pass, else reverted and listed as "tried, not kept"; one that would change the first pass's own work is kept only when it is also low-risk; cleanup and pruning are later items, pruning by revert and check; the delivery is always the best checked state (35.7). *Why:* R-DUE-4, R-DUE-5; BATS, Snell et al., Fang et al., TRIM, Zilberstein.

**D-DUE-5 (proposed).** The clock is current at every model request, in both modes: the meter line carries the time used of the run's and the phase, first pass, later, finalize, wrap-up or overdue, with BATS's tiers by share of the time left, and the first pass's progress, items whose checks pass, with its corrected estimate, or, where the bench finds a model takes shortcuts under it, the phase alone; a trusted steer marks each phase change, the guided prompt teaches each phase's policy, and the Harness enforces the stops; the figure shown is the whole time, the buffer the Harness's, and nothing tells the model to think less (35.8). *Why:* R-DUE-6; BATS, s1, Late but Valuable, Cognition, Anthropic's task budgets, TALE, Underthinking.

**D-DUE-6 (proposed).** Guided mode's reminders, worded plainly: (a) a scope cut, or an ask that doesn't stop the run, when the first pass no longer fits; (b) a note after N turns outside the first pass, 3 by default, pointing to the next pass-1 action, drift including checks run again, refactors outside the first pass and lint that done doesn't name; and (c) a wrap-up at 80% of the time; lean mode gets the meter line, and the phase steers where the bench finds a gain. In both modes the Harness answers a question about going on with agreed work itself, and turns "Should I also…" into a later item; nothing turns into action on silence (35.8). *Why:* R-DUE-6; Q-HARN-33; ImpossibleBench, StressPrompt, Overthinking o1, Refactoring Runaway, METR's RCT, Danger of Overthinking.

**D-DUE-7 (proposed).** No new step starts in the wrap-up window, the last 10% of the time, 1 to 10 minutes and never less than the wrap-up needs, which opens with the steer "Time's up: finish the step in hand and deliver what works now"; the stop lands between steps; at the deadline later work stops and the result lists what's done, checked, left and not kept; an unfinished first pass gets a grace of 25%, Overdue, only where what's left of it is known work that fits the grace, else the run stops and delivers what works; parked later calls are withdrawn at the deadline (35.9). *Why:* R-DUE-5; Sun et al., Real-Time Reasoning, Dean & Boddy, Zilberstein, Shape Up; Q-DUE-3, Q-DUE-4.

**D-DUE-8 (proposed).** The agent estimates each step and the Harness fits the steps to the time, never planning from the model's raw estimate; each estimate is corrected by the model's measured bias, from the device's log of planned against actual time once it holds 20 of the model's steps, else the bench's figure; correction removes bias, not error, so the buffer and re-fits stay; each step's start and end are timestamped; estimates show rounded, as "about" (35.10). *Why:* R-DUE-7; Jørgensen & Halkjelsvik, Can LLMs Perceive Time?, TimeArena, Buehler 1994, ExecPlans.

**D-DUE-9 (proposed).** Where ready work exceeds capacity, pass-1 work starts first, ranked by the run's state and critical path, and later work waits through the wait helper, with cause `host`, `job`, `agent` or `key` as fits; later and helping work run only in idle capacity, as short or stoppable jobs preempted when pass-1 work needs their cores; quick calls keep a short queue of their own; this changes §34's queues (35.13). *Why:* R-DUE-3; Autellix, Mesos, VenusRL, Borg NG.

**D-DUE-10 (proposed).** A program's run takes its program's or schedule's deadline; an open-ended program sets one per item; a child has its own first pass inside its parent's deadline (35.12). *Why:* R-DUE-1.

**D-DUE-11 (proposed).** The money budget and the deadline each bound a run; the first pass may use the whole budget, later and helping work only what's left after a 10% reserve for the final checks (35.20). *Why:* R-DUE-5.

**D-DUE-12 (proposed).** The deadline and time left show beside UI-27's bar; the plan shows First pass and Later; "Skeleton working" shows in the run, and "First pass ready" is a card and a notification; the delivery lists what's done and left; Extend and Stop now are always offered; Overdue shows on the busy dot's line; T33 shows the deadline and the first pass; Settings › Agents holds the defaults (35.21; DESIGN-UI.md). *Why:* R-DUE-1, R-DUE-4.

**D-DUE-13 (proposed).** The bench's deadline tasks come first and run each model with no deadline, a bare countdown and the tiers, and with the skeleton rule and without; it reports first pass on time, time to it, value at the deadline counted with arrival time, overrun, early stops beside late ones, drift, calls per solved task and calls missing, estimates' bias and error by kind of task, and cost and time beside the pass rate; it never scores a run against the agent's own estimate; it sets per model the clock's form, the lean phase steers, the reminders, N, the reasoning effort, the estimate correction, the wrap-up window and attempts; the record keeps each run's deadline, first-pass time and overrun, and the duration log (35.21). *Why:* R-DUE-7; Late but Valuable, Agentic Abstention, OTC-PO, SMART, Kuutila 2020, AI Agents That Matter, SelfBudgeter.

**D-DUE-14 (proposed).** A plan to a deadline is triaged into the smallest working end-to-end slice, its plan short, its steps sized well inside what the model finishes reliably and split or cut only where they fail or overrun; it fits when its forecast at the 80th percentile, its corrected schedule stretched by one pooled buffer the Harness holds, 40% to start and calibrated from the device's log to never below 25%, lands before the deadline less the person's review; the agent cuts until it fits, later work first and then the lowest-value first-pass items, never the checks or the skeleton, and starts at once while the person reviews the cuts; the skeleton works by about 20% of the time; the time left is re-divided as each step finishes, and the fit re-checked at 25%, 50% and 75% of the time and at each overrun by half, by counting first-pass items whose checks pass, cutting scope and never moving the deadline; later work comes in verified slices of about an hour of human-equivalent work; the first pass is delivered as one merged, checked result, pre-reviewed, with the later list as the next plan. The fit and the cut order hold for every run with a deadline (35.11). *Why:* CO-69: "get something working in 1 day"; ADaPT, METR time horizons, Flyvbjerg, Buehler 1994, DSDM, critical chain, Kuutila 2020, Shape Up, TimeArena, Real-Time Reasoning, Zilberstein, AIDev; Q-DUE-8, Q-DUE-9.

**D-DUE-15 (proposed).** Every host the Harness may place work on reports its physical and logical cores and load, memory, storage space and throughput, accelerators, power and thermal state every 5 s while a run is active, over the attach link's management mode, its latest kept as its host status in the person's vault; a hyper-thread counts as a fraction of a core; no server sees it (35.14). *Why:* R-DUE-8; CO-70; Hyper-Threading.

**D-DUE-16 (proposed).** Work is admitted by CPU, memory and storage together: memory the hard limit, kept at 10% headroom with no memory pressure, each kind admitted by its measured peak per 5-minute window plus 15%, the largest over the past hour, never a declared figure, and an unmeasured kind with a wider margin; CPU soft, the 95% target where the scheduler stops starting work, each kind counted by its average; storage room plus 10%, workspace copies at their measured size, and unpacking within the volume's bandwidth; a jobserver in GNU make's protocol caps the threads across tools; the OS's memory-pressure signal brakes admission at once; writer children with their own copies stay under 0.75 of a host's cores and under 24; on a host serving a local model, each pass-1 call's speed comes before total output; work that doesn't fit waits with cause `host`, never blocking the queue; §34's 8 jobs and 32 agents become backstops raised by the hosts' cores (35.15). *Why:* R-DUE-8; CO-70: "utilize maximum resources"; DRF, Borg, VenusRL, Autopilot, Kubernetes VPA, SWE-MiniSandbox, SWE-bench, Late but Valuable, AIOS.

**D-DUE-17 (proposed).** Work goes to the host with capacity by the cost of moving its data, hosts holding the workspace, packages and caches first, waiting up to 5 s for such a host; the first pass's serial steps go to the fastest cores and hosts; work past one host spreads to another; placement keeps within profiles and §7.8's gates and off a device on low battery or throttled; a new enclave is only proposed, with its cost and the time it saves, and stays the person's kind 19 (35.16). *Why:* R-DUE-8; Q-DUE-11; Borg, Autellix, Mesos, Hill & Marty, SWE-MiniSandbox.

**D-DUE-18 (proposed).** The scheduler, not the agent, orders and starts the work: the fit simulates the schedule over the hosts with the serial scheme, prioritized by latest start plus latest finish over a few passes, slow steps first, independent shards longest first, earliest finish only to choose a host, within Graham's floor and ceiling; each host added or plan changed is simulated first; idle hosts pull ready work (35.17). *Why:* CO-70: "use that as part creating a critical first pass plan"; TimeArena, Robotouille, Lova et al., Graham, Blumofe & Leiserson.

**D-DUE-19 (proposed).** While a host is under its target and work is ready, the scheduler starts pass-1 work, then the first pass's checks, wider tests and competing attempts, then later work, then read-only prefetch, within the budget; attempts only where they beat the same spend on one, independent and decided by checks; spare time never goes to longer thinking; idle cores with ready work show as a bottleneck (35.18). *Why:* CO-70: "keep cpu near 100% at all times working on the problem"; Gustafson, Hill & Marty, Token Economies, Inverse Scaling, Danger of Overthinking, [Rpt:ot]; Q-DUE-12.

**D-DUE-20 (proposed).** On a device the person is using, the Harness's work runs below theirs, the first pass at utility QoS and later and helping work at background QoS, or their equivalents, with its I/O priority lowered too, near 100% and yielding at once; 50% on battery below 30% or when throttled, its CPU-heavy work moving to other hosts, helping work stopping at serious heat and all but the person's step pausing at critical; when the person comes back to a device running at full, the work leaves it at once; hosts no one is at run at the full target (35.19). *Why:* R-PAR-5; Microsoft, Apple, Cilk-NOW; Q-DUE-10.

**D-DUE-21 (proposed).** The program's page and T2 show each host's CPU, memory and storage in use by the run; the meter line shows the CPU in use across the run's hosts; the bench measures time to the first pass against utilization and sets the targets per kind of host (35.21). *Why:* R-DUE-7, R-DUE-8.

#### 35.25 Questions

**Q-DUE-1.** A run with no deadline from the person or its program: what deadline? *Options:* (a) the agent proposes one, twice the first pass's corrected estimate, never its raw guess, at most a cap of 4 hours set in Settings › Agents, shown in T33 before the first write and changeable; (b) a fixed default, an hour; (c) none. *Answer:* (a). **Decided by the owner 2026-12-06 (CO-71):** "Agent proposes (Recommended)". A proposal from the work's own corrected estimate fits the work, where a model's raw guess can be several times too high; the cap keeps a wrong estimate from running all day; and the person sees it before anything is written. *Decider:* owner, decided (CO-71).

**Q-DUE-2.** May a later step start before the first pass is done? *Options:* (a) only beside it, as a job or a child that touches no key pass 1 touches and runs only in idle capacity, preempted when pass-1 work needs it, never in pass 1's place; (b) never; (c) whenever the agent chooses. *Answer:* (a). Idle capacity spent on later work takes nothing from the first pass; (b) wastes it, and (c) is the drift the owner described. *Decider:* peer review.

**Q-DUE-3.** The first pass isn't done at the deadline: what then? *Options:* (a) deliver what works and what's missing; go on with pass-1 work alone, marked Overdue, for a grace of 25% of the run's time, only where the first pass's remaining steps are known work, each with what it makes and an estimate, none of them an investigation, whose corrected critical path fits the grace; otherwise stop at the deadline; an attended run's card offers Extend and Stop, nothing waiting on the answer; no later work ever runs past the deadline; (b) always stop at the deadline and deliver what works, as Shape Up's circuit breaker gives no extension by default; (c) go on until the first pass is done. *Answer:* (a). **Decided by the owner 2026-12-06 (CO-71):** "Grace for known work (Recommended)". (b) can stop a first pass that needed only a known last step; (c) is the overrun the owner described. A grace only for known work that fits keeps the circuit breaker for everything else, and no run overruns its grace without the person's act. *Decider:* owner, decided (CO-71).

**Q-DUE-4.** How long is the wrap-up window? *Options:* (a) the last 10% of the run's time, at least 1 minute and at most 10, never less than the wrap-up itself needs, the bench setting it per model; (b) a fixed 5 minutes; (c) none. *Answer:* (a). Every cap overshoots by at least the response in flight, so new work must stop before the deadline; the window scales with the run, and the bench learns how long a model needs to land its work. *Decider:* peer review.

**Q-DUE-5.** May a run have no deadline? *Options:* (a) only when the person removes it on purpose, "No deadline" showing on the card, or for an open-ended program, each of whose items gets its own; (b) whenever no one sets one; (c) never. *Answer:* (a). **Decided by the owner 2026-12-06 (CO-71):** "Only on purpose (Recommended)". Every run is bounded by default, and the person can still choose otherwise. *Decider:* owner, decided (CO-71).

**Q-DUE-6.** Who ranks later work, and by what? *Options:* (a) the agent, by expected value per minute, re-ranked as time runs out; the reviewer may reorder, and the person may reorder in the plan view; (b) the person, before work starts. *Answer:* (a). (b) makes the person a bottleneck before the first step; the person can still reorder at any time. *Decider:* peer review.

**Q-DUE-7.** Does the first pass's delivery notify the person? *Options:* (a) yes, once per run, as "First pass ready", which can be turned off in Settings › Agents; (b) only if the person turned it on, as "Tell me when it finishes" is (DESIGN-UI.md Q-UI-99). *Answer:* (a). **Decided by the owner 2026-12-06 (CO-71):** "Notify by default (Recommended)". The first pass is the moment the person can use the work, and the owner asked that it come early. It changes Q-UI-99's "Needs you + opt-in finish" for this one notice. *Decider:* owner, decided (CO-71).

**Q-DUE-8.** Who confirms the cuts? *Options:* (a) the agent cuts and starts at once; the person sees the cut list and may move items back, which re-fits the plan; nothing waits on them; (b) the person approves the cuts before work starts. *Answer:* (a). **Decided by the owner 2026-12-06 (CO-71):** "Agent cuts, I adjust (Recommended)". Under (b) the first hours of a one-day plan could pass waiting for the person. *Decider:* owner, decided (CO-71).

**Q-DUE-9.** How often is the fit re-checked? *Options:* (a) the Harness re-divides the time left as each step finishes, and checks the fit at 25%, 50% and 75% of the time and whenever a step overruns its estimate by half, counting the first-pass items whose checks pass, the skeleton due by the 25% check; the agent is asked to cut only where the fit fails; (b) only at the halfway mark; (c) at every step, the agent re-planning each time. *Answer:* (a). The arithmetic is cheap, so it runs at every step's end; asking the agent to re-plan only at the quarter marks and at overruns catches a slip while there is still time to cut, without re-planning after every step, and counting checked items keeps the agent's own "done" out of it. *Decider:* peer review.

**Q-DUE-10.** On the device the person is using: near 100% at low priority, or leave headroom? *Options:* (a) near 100%, below the person's own priority, I/O included, so the person's work always comes first, and leaving at once when they return; 50% on low battery or when throttled, the heavy work moving to other hosts; the full target on hosts no one is at; (b) 50% always on that device. *Answer:* (a). **Decided by the owner 2026-12-06 (CO-71):** "Near 100%, low priority (Recommended)". Lower CPU and I/O priority give the person the device the moment they need it, so headroom held back only idles the cores. *Decider:* owner, decided (CO-71).

**Q-DUE-11.** May the Harness add hosts, such as a new enclave, to go faster? *Options:* (a) it may propose one, with its cost and the time it would save in the simulated schedule, creating it staying the person's approval, as now, never automatic; (b) create one within the budget. *Answer:* (a). A new enclave costs the person money and is kind 19, which only they approve, and another host doesn't always shorten a schedule. *Decider:* peer review.

**Q-DUE-12.** What may idle cores run beyond the first pass? *Options:* (a) in order: the first pass's checks, wider tests and competing attempts decided by checks; then later work; then read-only prefetch; all within the run's budget, changing nothing outward but by later work's own approvals, helping work's results kept only if used; (b) later work only; (c) nothing. *Answer:* (a). Review, not generation, is where agent work stalls, so evidence the person can trust comes before more output; (b) and (c) leave cores the owner asked to keep busy idle. *Decider:* peer review.

#### 35.26 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| The first pass is cut too thin to be of use | medium | a delivery that works but misses what matters | `first_pass` must meet `done`; the checks and the skeleton are never cut; the reviewer's pre-review; the person sees every cut and moves items back |
| The clock makes the model hurry, take shortcuts or scope down | medium | worse work near the deadline | the scope fixed up front; the whole time shown, the buffer the Harness's; later work carries over; plain reminders; the bench may show the phase alone (35.8) |
| Estimates are wrong | high | overruns, or idle time | the correction from the device's log and the bench; the pooled buffer; re-fits at each step and quarter; the wrap-up window |
| An agent puts too little in the first pass, to deliver early | medium | an early delivery of little | the checks gate the first pass; the delivery consult; the judge (§31.11) |
| An agent games the checks under pressure | medium | a green first pass that isn't right | checks it can't edit; the honest way out, cut or ask; the report check and the reviewer |
| Reverting later work loses useful partial work | medium | work redone | "tried, not kept" lists it; the record keeps what it did (§24) |
| The deadline cuts off a nearly finished later step | medium | value lost | later items start only where they fit; the window and its notice; Extend |
| The person's review doesn't fit the deadline | medium | something working, not yet looked at | the fit counts the review; one merged result, pre-reviewed |
| The "First pass ready" notice tires the person | low | the notices go unread | once per run; its switch |
| Near 100% CPU slows the person's own device | medium | a sluggish device | lower CPU and I/O priority; leaving at once when they return; 50% on battery or throttled, the heavy work moved |
| A job's measured peak misjudges its memory | medium | swapping or a killed job | 15% over the hour's peak; the OS's pressure signal brakes at once; a killed job's figure raised and the job queued again |
| More hosts or a changed plan make the schedule longer | low | a later first pass | each change simulated before it is kept (35.17) |
| Workspace copies fill a host's storage | medium | writes fail | copies at their measured size, counted while they exist and removed after their merge; the 10% reserve |
| Helping work spends money for nothing | medium | spend | only in idle capacity, within the run's budget and its reserve; attempts only where the bench found them worth it; results kept only if used |
| The host status's write times show when runs happen | low | the store learns that a run started | written at run starts and ends and every 5 minutes, as offers are; the record's own pushes show as much |

#### 35.27 Phasing

This section lands in the second pass, after the current design and entry 1, in three steps:

1. **The bench's deadline tasks first.** No published study compares deadline framings for coding agents [Rpt:ot], so the tasks and reports of 35.21 come before what they judge: no deadline, a bare countdown and the tiers; the skeleton rule on and off; and the measures, the duration log among them.
2. **Then the loop's changes**, which ride on its existing `Steer` and `FollowUp` hooks (§7.4): the deadline, its sources and changes, and children's and programs' deadlines; the two passes, the refusal of later work and the guided gate; the first pass's gate, checkpoints and delivery; later items kept only where the checks pass, sent as follow-ups; the clock and its tiers on the meter, the phase steers and the guided paragraph; the reminders and the answers to questions about going on; the wrap-up window, its notice, the stop at the deadline and Overdue; the estimate correction; plans to a deadline with their fit, cuts and review; the scheduler's first-pass order; and budgets beside deadlines.
3. **The host scheduler last**, with the person's own devices as remote harnesses: the hosts' reports, admission by capacity with cause `host`, the jobserver and the backstops, placement, the simulated schedule over the hosts, filling idle capacity, and the priorities on the person's device; providers' enclaves join as they qualify (M14).

§19.4 counts the effort.

### Changes to the current text

Each item names the place in DESIGN-COMPUTE.md, quotes enough of its words to find them, and gives the new words. Quotes are as of the text with entry 1 folded in: origin/sidecar 03f9d1a4, then entry 1's 121 items. Each occurs once in that text unless the item says "both places". An item marked "entry 1's text" quotes words that entry 1 adds or changes, and changes them again. "Replace" swaps the quoted words for the new ones; "After … add" inserts the new text on the line after the quoted one, and "Before" on the line before it. The items run in the file's order. §35, above, goes in after §34 and before Appendix A; Appendix K's changes follow these items, in their own section.

#### Front matter and §1 to §6

1. **Item 1 of the list of additions** (entry 1's text). Replace:

```text
It works in parallel by default: a wait holds only the work that depends on it, and every wait is listed with its deadline and its default (CO-67, §34, Appendix K).
```

with:

```text
It works in parallel by default: a wait holds only the work that depends on it, and every wait is listed with its deadline and its default (CO-67, §34, Appendix K). Every run has a deadline, and its plan puts a critical first pass first, delivered as soon as its checks pass, then fills the time left; the Harness knows the CPU, memory and storage of each host it can use, and keeps them working on the run (CO-69, CO-70, §35).
```

2. **Owner statements, the lead-in** (entry 1's text). Replace:

```text
and for CO-67 and CO-68 2026-12-06, in the order given.
```

with:

```text
and for CO-67 to CO-71 2026-12-06, in the order given.
```

3. **Owner statements, the table** (entry 1's text). After the row that starts `| CO-68 | Asked CO-67's questions one at a time`, add:

```text
| CO-69 | "Another issue most harnesses have with getting work done is there is no concept of a deadline. For example codex will keep working on random unimportant "absolute correctenss" issues even when it's past the deadline. Our harness should guide agents to scope their work to only the most critical first pass, and only if there is time add additional work. All work needs to prioritize the critical first pass and the sticking to the critical first pass within the deadline. It's better to finish the critical first pass early and then fill in additional work after." Then, continuing: "Like if i have a design plan and say i need it doen in 1 day, i want the harness to streamline as much as posisble to get something working in 1 day" (2026-12-06) | §35; Appendix K; §2.8, §7.2, §7.4 to §7.6, §7.9, §7.17, §15.1, §16.4, §18, §18.1, §19.1, §19.4, §20.6, §24.4, §29.4, §29.8, §29.10, §31.4, §31.5, §31.7 to §31.10, §33.5, §33.6, §33.10 to §33.12, §33.15, §34.5, §34.6, §34.8, §34.10, §34.12, §34.16, §34.17; Appendices A to I |
| CO-70 | "Also I want our harness to be aware of all the cpu, memory, and storage available on each host and use that as part creating a critical first pass plan. We need to utilize maximum resources and for example keep cpu near 100% at all times working on the problem" (2026-12-06) | §35.14 to §35.19; Appendix K; §1.5, §2.8, §6.5, §7.2, §7.4, §7.6, §7.9, §7.10, §20.6, §20.7, §34.5, §34.6, §34.8, §34.15 to §34.18; Appendices A to G, I |
| CO-71 | Asked CO-69's and CO-70's questions one at a time: Q-DUE-1 "Agent proposes (Recommended)"; Q-DUE-3 "Grace for known work (Recommended)"; Q-DUE-5 "Only on purpose (Recommended)"; Q-DUE-7 "Notify by default (Recommended)"; Q-DUE-8 "Agent cuts, I adjust (Recommended)"; Q-DUE-10 "Near 100%, low priority (Recommended)"; then, asked whether CO-70's "use every host's CPU" should change CO-6, so that builds and tests could run on the person's own devices, "Keep CO-6 as is", over an opt-in sandboxed worker and a shell with no sandbox; then, asked about the five earlier positions that CO-69 and CO-70 change (Q-INTENT-2, Q-INTENT-4, Q-HARN-33, Q-PROG-2 as CO-68 decided it, and Q-UI-88), "Approve all five (Recommended)" (2026-12-06) | the questions named; §35.1, §35.16, §35.23 (CO-6 kept); §7.4, §29.10, §33.6, §33.11, and DESIGN-UI.md's Q-UI-88 and Q-UI-99 (the positions approved); Appendices B, D and F to I |
```

4. **How to read, Codes** (entry 1's text). Replace:

```text
AMP §31, RG §32, INTENT §33, PAR §34.
```

with:

```text
AMP §31, RG §32, INTENT §33, PAR §34, DUE §35.
```

5. **Contents** (entry 1's text). After:

```text
- [34. Parallel by default: no bottlenecks, no blockers](#34-parallel-by-default-no-bottlenecks-no-blockers)
```

add:

```text
- [35. Deadlines, the critical first pass, and every host's resources](#35-deadlines-the-critical-first-pass-and-every-hosts-resources)
```

6. **§1.5, the vault.** After the row that starts `` | §16.7: `ur install <claude\|codex\|grok>` writes a harness's MCP entry and hooks, for the record | ``, add:

```text
| §16.6: MCP's and the Harness's evs writes to the vault are refused on its `harness/` path, and on `offers/` since CO-52 | the vault also gains `hosts/`, each host's latest resources, which only that host's daemon writes (§35.14, Appendix D) | CO-70 |
```

7. **§2.8, what servers learn.** After the paragraph that starts `Context history (§24) adds three things its network's store learns`, add:

```text
Deadlines and hosts' resources (§35) add nothing to these lists. A run's deadline, its passes, cuts and checkpoints are entries of its record. Each host's CPU, memory, storage, power and thermal state travel only between the person's own devices and enclaves, over the attach link, sealed end to end, and its latest sits in the person's vault as `hosts/<sidecar_id>.json`, whose writes show a store only their writer, padded size and times, as every vault write does, at times the record's own pushes already show (§35.14).
```

8. **§6.5, sharing one model** (entry 1's text). Replace:

```text
§7.9's backstop of 32 agents a run bounds agents at work, not concurrent local calls
```

with:

```text
§7.9's backstop on agents a run (§34.8, §35.15) bounds agents at work, not concurrent local calls
```

#### §7

9. **§7.2, the requirements** (entry 1's text). After the row that starts `| R-HARN-18 |`, add:

```text
| R-HARN-19 | Every run has a deadline: the Harness puts a critical first pass first and delivers it as soon as its checks pass, fills the time left with later work kept only where the checks still pass, and stops later work at the deadline; it knows every host's CPU, memory and storage, plans with them, and keeps them working on the run, the person first on their own device | CO-69, CO-70 |
```

10. **§7.4, the spec.** After:

```text
	Budget   *HarnessBudget    // USD per day, per month and per run (§16.4)
```

add:

```text
	Deadline time.Duration     // its runs' default deadline, from each run's start; zero: none of its own (§35.5)
```

11. **§7.4, the agent.** After:

```text
	SetModel(model string) error
```

add:

```text
	SetDeadline(at time.Time) error // the person's origin only, never an agent's: moves the run's deadline; the zero time removes it (§35.5)
```

12. **§7.4, the loop's table, the Guardrails row.** Replace:

```text
loops caught; a result over the model's cap shown as head and tail, the rest read with `result_read` (§31.5) |
```

with:

```text
loops caught; a later step started while a first-pass step is open refused, and a question about going on with agreed work answered by the Harness (§35.6, §35.8); a result over the model's cap shown as head and tail, the rest read with `result_read` (§31.5) |
```

13. **§7.4, the Checks row, and a Deadline row after it.** Replace:

```text
| Checks | (ours) before a run ends, the Harness checks its result where it can, tests, a read-back, files that parse, and the run's `check` says how; the agent's own "done" never counts as success (§31.7) |
```

with:

```text
| Checks | (ours) before a run ends, the Harness checks its result where it can, tests, a read-back, files that parse, and the run's `check` says how; also each step as it lands, the first pass before it is delivered, and each later step before it is kept (§35.7); the agent's own "done" never counts as success (§31.7) |
| Deadline | (ours) every run has one, the person's, its program's, or one its agent proposes (§35.5); its plan puts a critical first pass first, delivered as soon as its checks pass, and later work after it (§35.6, §35.7); the clock on the meter, with BATS's tiers: a phase and a policy for each share of the time left (§35.8); no new step in the last tenth, and later work stopped at the deadline (§35.9) |
```

14. **§7.4, the modes' table, the Prompt row** (entry 1's text). Replace:

```text
| Prompt | Pi's system message with its tool rules and §34.12's paragraph on working in parallel, then the sidecar skill |
```

with:

```text
| Prompt | Pi's system message with its tool rules, §34.12's paragraph on working in parallel and §35.8's on the deadline, then the sidecar skill |
```

15. **§7.4, the modes' table, the Reminders row** (entry 1's text). Replace:

```text
| Reminders | summary reminders (§20.6), plan reminders (DESIGN-UI.md Q-UI-101) and the batching reminder (§34.12) | none; the Harness writes a due summary itself (Q-HARN-33) |
```

with:

```text
| Reminders | summary reminders (§20.6), plan reminders (DESIGN-UI.md Q-UI-101), the batching reminder (§34.12) and the deadline's scope, drift and wrap-up reminders (§35.8) | none; the Harness writes a due summary itself (Q-HARN-33); the deadline's phase steers only where the bench finds the model gains from them (§35.8) |
```

16. **§7.4, the modes' table, the shared row.** Replace:

```text
| The meter, `bash`'s `timeout_s`, approvals, taint and budgets | the same | the same |
```

with:

```text
| First pass | `first_pass`, and `deadline` unless the run has none, required in the first plan of a new prompt, before its first write (§35.6) | offered in `work_plan`'s description; required where the bench finds the model gains (§35.6) |
| The meter with its clock, `bash`'s `timeout_s`, approvals, taint, budgets, the deadline and its stops | the same | the same |
```

17. **§7.4, the lean prompt.** Replace:

```text
each turn the Harness adds one line: the turn, the context in use, tokens and cost so far, the budget
left, and the time elapsed. Some actions ask the person first. When the task is done, reply without
calling a tool, and say what you produced and where.
```

with:

```text
each turn the Harness adds one line: the turn, the context in use, tokens and cost so far, the budget
left, the time used of the run's deadline with its phase, and the CPU in use while jobs run. work_plan
may mark each step's pass, 1 or later: the steps marked 1 are delivered as soon as their checks pass;
the later ones are kept only where the checks still pass, and what isn't done carries over to the next
plan. In the run's last part no new step starts, and at the deadline the later steps stop. Some actions
ask the person first. When the task is done, reply without calling a tool, and say what you produced
and where.
```

18. **§7.4 and §34.12, the meter's example line** (both places; entry 1's text). Replace:

```text
[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 23 min | waits 4 min (person 3, provider 1) | parallel 2.4 | hedges 2 ($0.03)
```

with:

```text
[sidecar] turn 12 | context 48.7K of 200K | in 1.21M (cached 0.94M) out 41K | $1.84 | budget left $8.16 (run) | 12 of 30 min · first pass 3 of 5 · about 9 min for it | CPU 96% on 3 hosts | waits 4 min (person 3, provider 1) | parallel 2.4 | hedges 2 ($0.03)
```

19. **§7.4, the meter's bullets** (entry 1's text). Replace:

```text
- `waits`, the run's time waiting so far by cause, `parallel`, its work time over its wall time, and `hedges`, the router's hedged calls and their cost, show once they apply (CO-67, §34.12).
- The line is the Harness's own text, trusted, about 30 tokens, and about 50 once `waits`, `parallel` and `hedges` show. It never says what to do. The record keeps it with the result it ends (§24.4), and the person sees the same numbers through §7.6's `usage`.
```

with:

```text
- `waits`, the run's time waiting so far by cause, `parallel`, its work time over its wall time, and `hedges`, the router's hedged calls and their cost, show once they apply (CO-67, §34.12).
- `12 of 30 min · first pass 3 of 5 · about 9 min for it` is the run's clock: the time used of its deadline, counted from the person's request, in place of the time elapsed, and its phase, here the first pass with its items whose checks pass and the corrected estimate for the rest; the bench may set a model to see the phase alone. `CPU 96% on 3 hosts` is the CPU in use across the hosts the run has work on, shown while jobs or children run (CO-69, CO-70, §35.8, §35.21).
- The line is the Harness's own text, trusted, about 30 tokens, about 50 with the clock and the CPU, and about 70 once `waits`, `parallel` and `hedges` show. It never says what to do: the phase names where the run is, and the guided prompt says what each phase asks (§35.8). The record keeps it with the result it ends (§24.4), and the person sees the same numbers through §7.6's `usage`.
```

20. **§7.6, the `usage` row** (entry 1's text). Replace:

```text
its parallelism and its hedges (§34.12) | the cost meter |
```

with:

```text
its parallelism and its hedges (§34.12); the time used of its deadline, its phase and the first pass's progress, and the CPU in use across its hosts (§35.8, §35.21) | the cost meter |
```

21. **§7.6, the `wait` row** (entry 1's text). Replace:

```text
its cause (person, approval, job, agent, provider, store, session, device, key)
```

with:

```text
its cause (person, approval, job, agent, provider, store, session, device, key, host)
```

22. **§7.6, the `call_parked` row** (entry 1's text). Replace:

```text
was denied or expired (§34.6) |
```

with:

```text
was denied, expired, or was withdrawn at the run's deadline (§34.6, §35.9) |
```

23. **§7.6, the events' table** (entry 1's text). After the row that starts `` | `call_parked`, `call_resumed` | sidecar | ``, add:

```text
| `deadline` | sidecar | the run's deadline and its source, the person, the program, the spec, the agent's proposal or the default; each change, with who made it; each phase change, with its tier; Overdue, with the grace's end (§35.5, §35.8, §35.9) | the deadline and the time left beside the run's bar, with Extend and Stop now (DESIGN-UI.md) |
| `first_pass` | sidecar | `stage`: the skeleton working, then the first pass delivered: what it does, its checks' results, the reviewer's findings, its checkpoint, a commit or an EVS snapshot, and the time (§35.7, §35.11) | "Skeleton working", then "First pass ready", cards in the run, the second with a notice unless the person turned it off |
| `later_step` | sidecar | a later step started, kept with its checkpoint, or reverted as tried and not kept, with why; at the deadline, what's left in ranked order (§35.7, §35.9) | the plan's Later list |
| `plan_cut` | sidecar | a step moved from the first pass to later, or back by the person, with why and how far behind: "Cut: OAuth login → later; 40 min behind" (§35.11) | a line in the plan and the run |
| `hosts` | sidecar | each host the run has work on: its CPU, memory, storage, accelerators, power and thermal state, and the run's use of each, at most one update every 5 s; never to a server (§35.14) | each host's CPU, memory and storage in use by the run, on the program's page and in T2 |
```

24. **§7.9, the launch** (entry 1's text). Replace:

```text
`agent_launch(name, model, instructions, tools?, where?, budget?, intent?, paths?, workspace?, hedge?)` starts a child agent
```

with:

```text
`agent_launch(name, model, instructions, tools?, where?, budget?, intent?, paths?, workspace?, hedge?, deadline?)` starts a child agent
```

25. **§7.9, what the launch carries** (entry 1's text). Replace:

```text
`answer_schema` (below), `workspace` and `hedge` (§34.9);
```

with:

```text
`answer_schema` (below), `workspace`, `hedge` (§34.9) and `deadline`, inside the parent's (§35.5);
```

26. **§7.9, the limits** (entry 1's text). Replace:

```text
no fixed width, the run's budget and the providers' limits bounding how many run at once, with a backstop of 32 agents at work a run, a launch past which waits through the wait helper, cause `agent`, and starts as one ends, never refused (§34.8, Q-PAR-9);
```

with:

```text
no fixed width, the hosts' capacity (§35.15), the run's budget and the providers' limits bounding how many run at once, with a backstop of 32 agents at work a run, or half the logical cores across its hosts if that is more, a launch past which waits through the wait helper, cause `agent`, and starts as one ends, first-pass work first, never refused (§34.8, §35.13, Q-PAR-9);
```

27. **§7.10, the management mode's commands.** After:

```text
           ur_subscribe {from?: {<agent>: seq}, agents?, level?}
                                           the events of every agent, or of those named, each carrying its
                                           "agent", replayed from the incarnation's journal of each run past
                                           the seq given for it; level status sends state changes only, so
                                           a phone watching several enclaves takes no deltas
```

add:

```text
           ur_hosts {}                     this host's resources, at once and then every 5 s while
                                           the caller has a run with work here: physical and logical
                                           cores, model and load; memory total, available and pressure;
                                           each workspace volume's free space and throughput; any GPU or
                                           NPU and its memory; on battery or not, and the charge; and the
                                           thermal state (§35.14); from the sponsor's origins only, its
                                           person, its devices' runs and its own enclaves'
```

28. **§7.17, phasing** (entry 1's text). After:

```text
Parallel by default (CO-67) comes in the second pass, after M11 to M16, in §34.19's three steps.
```

add:

```text

Deadlines, the first pass and every host's resources (CO-69, CO-70) come in the second pass after it, in §35.27's three steps.
```

#### §15 to §24

29. **§15.1, `ur harness deadline`.** After the row that starts `` | `ur harness instructions [show\|edit]` ``, add:

```text
| `ur harness deadline [<time>\|+<duration>\|none]`, `ur harness --deadline <time\|duration> "<prompt>"` | §35.5: shows the current run's deadline, or sets, extends or removes it, "No deadline"; the person's own act, read from /dev/tty with no harness process among its ancestors (DESIGN §5.8), never a run's |
```

30. **§16.4, deadlines beside budgets** (entry 1's text). After the paragraph that starts `**Alternates** (CO-67).`, add:

```text
**Deadlines** (CO-69). A run's deadline bounds it beside its budget (§35.20): the first pass may spend the run's whole budget, and later work, and the helping work of idle cores, only what's left after a reserve for the final checks, 10% of the run's budget, each stopping at whichever bound comes first. The person's deadline defaults live in their harness config's `deadlines` key, `{"default_min": 60, "cap_min": 240, "first_pass_notice": true}`: the deadline a run takes when nothing else gives one, the most an agent may propose, and whether "First pass ready" notifies them (§35.5, §35.7); only their own act writes it, as for the `models` key (DESIGN §16.6, §16.7).
```

31. **§18, the table** (entry 1's text). After the row that starts `| Parallel by default (CO-67) |`, add:

```text
| Deadlines and hosts (CO-69, CO-70) | INTEGRATION.md's DUE-1 to DUE-23: a deadline from the person's words, a proposed one shown before the first write, and the person's changes reaching the next meter line; a later step refused while the first pass is open, and one beside it on spare capacity; the first pass checked, checkpointed and delivered before any later step's first call; later steps kept only where the checks pass; the clock on every meter line, in both modes, and the bench's three framings of it; the drift and scope reminders; the wrap-up window, its notice and the stop at the deadline; Overdue's grace only for known work; children's and programs' deadlines; the first pass ahead of later work in every queue; a plan to a deadline triaged, fitted with the Harness's buffer, cut in the fixed order and re-checked, never the deadline moved; each host's reports reaching no server; admission by capacity with cause `host`, measured peaks, the memory-pressure brake and the backstops raised by the hosts' cores; placement near the data; a shorter schedule over more hosts; idle cores on helping work; the person's device kept responsive at full load; the bench's deadline reports and settings |
```

32. **§18.1, score and cost** (entry 1's text). Replace:

```text
Since CO-67 the bench also reports each task's wall time, its critical path, its time waiting by cause, its share of time inside tools and its parallelism (§34.12).
```

with:

```text
Since CO-67 the bench also reports each task's wall time, its critical path, its time waiting by cause, its share of time inside tools and its parallelism (§34.12). Since CO-69 and CO-70 each task also runs to a deadline set from its size, with no deadline, a bare countdown and the tiers of §35.8, and the bench reports whether its first pass was on time, the time to it, the value at the deadline, the overrun, the turns spent drifting, cost and time beside the pass rate, and the hosts' utilization (§35.21).
```

33. **§19.1, after the parallel paragraph** (entry 1's text). After the paragraph that starts `**Parallel by default** (CO-67). In the second pass`, add:

```text
**Deadlines and hosts** (CO-69, CO-70). In the second pass, after entry 1's parallel Harness, in three steps (§35.27): first the bench's deadline tasks, with no deadline, a bare countdown and the tiers, the skeleton rule on and off, and the duration log; then the loop's changes, on its `Steer` and `FollowUp` hooks: the deadline and its sources, the two passes and the refusal of later work, the first pass's gate, checkpoints and delivery, later items kept only where the checks pass, the clock and its tiers on the meter with the phase steers and the guided paragraph, the reminders and the answers to questions about going on, the wrap-up window and its notice, the stop at the deadline and Overdue, the estimate correction, plans to a deadline, programs' deadlines, the scheduler's first-pass order and budgets beside deadlines; and last the host scheduler, with the person's own devices as remote harnesses: the hosts' reports, admission by capacity with the `host` wait, the jobserver and the backstops, placement, the simulated schedule over the hosts, filling idle capacity and the priorities on the person's device, providers' enclaves joining as they qualify. Its exit adds INTEGRATION.md's DUE-1 to DUE-23 passing.
```

34. **§19.4, after the parallel effort** (entry 1's text). After the paragraph that starts `Parallel by default (CO-67) adds about`, add:

```text
Deadlines, the critical first pass and every host's resources (CO-69, CO-70) add about 8.25 to 13 engineer-months by inference, in the second pass, all of it track H's and none of it waiting on another company. First, the bench's deadline tasks, their three framings, reports and settings, and the duration log 0.25-0.5. Then the loop's changes: the deadline, its sources and changes, children's deadlines, `ur harness deadline` and the sdk's 0.5-0.75; the two passes, the refusal of later work and the guided gate 0.5-0.75; the first pass's gate, checkpoints and delivery, and later items kept or reverted and sent as follow-ups, 0.75-1.25; the clock and its tiers on the meter, the phase steers, the guided paragraph, the reminders, the estimate correction and the events 0.5-0.75; the wrap-up window and its notice, the stop at the deadline, Overdue and withdrawn parked calls 0.5-0.75; plans to a deadline with their fit, cuts and review, and programs' deadlines, 0.75-1.25; the scheduler's first-pass order 0.25-0.5; budgets beside deadlines 0.25; and the cards and screens in the apps and the console 0.75-1. Last, the host scheduler: the hosts' reports over the management link and the vault, on each platform, 0.75-1.25; admission by capacity, measured peaks, the jobserver, the memory-pressure brakes and the backstops 0.75-1; placement 0.5-0.75; the simulated schedule over the hosts, with shards and helping work, 0.75-1.25; the priorities on the person's device, with battery and thermal state, 0.25-0.5; and a scripted host-metrics source for the tests 0.25-0.5. So the whole, with the second pass's CO-67 and CO-69, is about 135.5 to 191.
```

35. **§20.6, the status.** Replace:

```text
| Content | `{"state": "working\|waiting\|idle\|blocked\|offline", "activity": "<= 200 chars", "task": "<= 120 chars", "updated": "…", "run_id": "…"}` | sections Completed, In progress, Blocked, Next; at most 8 KiB |
```

with:

```text
| Content | `{"state": "working\|waiting\|idle\|blocked\|offline", "activity": "<= 200 chars", "task": "<= 120 chars", "updated": "…", "run_id": "…", "deadline": "…", "first_pass": "3/5\|ready\|overdue"}`, the last two once its run has a deadline (§35.5) | sections Completed, In progress, Blocked, Next; at most 8 KiB |
```

36. **§20.6, hosts.** After the paragraph that starts `A status or summary push carries the same sealed provenance as an inbox message (20.7)`, add:

```text
**Hosts** (CO-70). A host's resources don't go in its status, since the agents repo is also read by the cloud agents a member sponsors (§20.4). Its samples reach the run's Harness over the attach link's management mode (§7.10, `ur_hosts`), and its latest, its host status, sits in the person's vault as `hosts/<sidecar_id>.json`, written only by its daemon, at each run's start and end and every 5 minutes, as offers are (§7.12, §35.14).
```

37. **§20.7, where agents wait** (entry 1's text). Replace:

```text
§7.9's backstop of 32 agents a run counts agents at work
```

with:

```text
§7.9's backstop on agents a run (§34.8, §35.15) counts agents at work
```

38. **§24.4, what is kept.** After the row that starts `| Each call |`, add:

```text
| Deadlines and passes | `deadline` entries: the deadline, its source and each change, with who made it; each step's start and end, timestamped (§35.10); each checkpoint, a commit or an EVS snapshot, and the first pass's delivery; each cut, and each later step kept or reverted, with why (§35.5 to §35.11) | — |
```

#### §29 and §31

39. **§29.4, the program** (entry 1's text). Replace:

```text
	Steps       []ProgramStep  // the plan's graph, so a re-run fans out the same way (§34.8)
```

with:

```text
	Steps       []ProgramStep  // the plan's graph, so a re-run fans out the same way (§34.8)
	Deadline    time.Duration  // each run's, from its start; zero: its schedule's window, else none of its own (§35.12)
	ItemDeadline time.Duration // an open-ended program's: each item's, from its arrival (§35.12)
```

40. **§29.4, a step** (entry 1's text). Replace:

```text
	Agent     string   // the agent that runs it as a child; empty for the entry agent's own step
```

with:

```text
	Agent     string   // the agent that runs it as a child; empty for the entry agent's own step
	Pass      string   // "1" | "later" (§35.6)
	Estimate  int      // minutes: the agent's estimate (§35.10)
	Skeleton  bool     // a step of the thinnest end-to-end path (§35.11)
```

41. **§29.4, runs** (entry 1's text). Replace:

```text
where the manifest keeps the plan's graph, each step whose needs are met launches at once (§34.8).
```

with:

```text
where the manifest keeps the plan's graph, each step whose needs are met launches at once (§34.8). Each run has its deadline (§35.12) and is planned to it (§35.11, D-DUE-14): its first pass first, delivered as soon as its checks pass, and what is left for later the plan the next run may continue.
```

42. **§29.8, `agentx.json`.** Replace:

```text
"source", "entry", "inputs", "files": {path: sha256 hex}}
```

with:

```text
"source", "entry", "inputs", "deadline", "item_deadline", "files": {path: sha256 hex}}
```

43. **§29.8, `plan.json` and `schedule.json`** (entry 1's text). Replace:

```text
  plan.json              optional: the plan's graph, {"steps": [{"id", "title", "after", "makes", "agent"}]} (§34.8)
  schedule.json          optional: the trigger and runner kind (29.10); an import reads it as off
```

with:

```text
  plan.json              optional: the plan's graph, {"steps": [{"id", "title", "after", "makes", "agent", "pass",
                         "estimate", "skeleton"}]} (§34.8, §35.6)
  schedule.json          optional: the trigger, its window's end and the runner kind (29.10); an import reads it
                         as off
```

44. **§29.10, deadlines.** After the paragraph that starts `` **Triggers.** `daily HH:MM` ``, add:

```text
**Deadlines** (CO-69). A schedule may also end its window, `daily 07:00 due 07:30`, which is each of its runs' deadline; without one, a run takes the program's deadline, else twice its agent's estimate within the person's cap (§35.5, §35.12). A run that starts late, within the catch-up window, keeps its window's length from its start. Its parked actions of later work are withdrawn at its deadline, and those of its first pass wait for the pause limit, as below (§35.9).
```

45. **§31.4, what the bench reports** (entry 1's text). Replace:

```text
parked results, answers, jobs and children's answers, on and off, paired (§34.12).
```

with:

```text
parked results, answers, jobs and children's answers, on and off, paired (§34.12). Since CO-69 and CO-70 it also runs its tasks with deadlines, each model with no deadline, a bare countdown and the tiers of §35.8, and reports for each whether the first pass was on time, the time to it, the value at the deadline counted with when it arrived, the overrun, early stops beside late ones, the turns drifting, calls per solved task, and the time to the first pass against the hosts' utilization (§35.21).
```

46. **§31.5, the first pass.** After the paragraph that starts `- **Result caps.**`, add:

```text
- **The first pass** (§35.6, §35.8). In both modes, while a first-pass step is open, a later step set to doing, launched as a child or started as a job is refused, unless it runs beside the first pass; and a question about going on with agreed work is answered by the Harness. In guided mode the scope and drift detectors add reminders (a) and (b), and 80% of the time without a delivered first pass adds (c).
```

47. **§31.7, outcome checks** (entry 1's text). Replace:

```text
and a merged child's branch is checked as it is merged (Q-AMP-2, §34.8, §34.10):
```

with:

```text
and a merged child's branch is checked as it is merged, as are each pass-1 step as it lands, the first pass before it is delivered and each later step before it is kept (Q-AMP-2, §34.8, §34.10, §35.7):
```

48. **§31.8, the settings** (entry 1's text). After the paragraph that starts `- **Parallel** (§34). Whether the results the model sees later`, add:

```text
- **Deadlines** (§35). Whether the meter shows the countdown or the phase alone, and whether a lean model gets the phase steers; the reminders' thresholds and N; the reasoning effort for runs with a deadline; the estimate correction; the wrap-up window; whether lean mode requires the passes; and whether attempts beat the same spend on one (§35.21).
```

49. **§31.9, early stops.** Replace:

```text
The stop offers to continue, another model, or a local one.
```

with:

```text
The stop offers to continue, another model, or a local one. A run's deadline stops its later work, and an unfinished first pass at the deadline or its grace's end, delivering what works (§35.9).
```

50. **§31.10, when the reviewer is consulted** (entry 1's text). Replace:

```text
and before the agent delivers, when it reviews the result against the task with the checks' results, the run's end waiting for it.
```

with:

```text
and before the agent delivers its first pass, when it reviews the result against the task with the checks' results, the first pass's delivery waiting for it (§35.7); the run's final delivery takes a consult only where the cap has one left.
```

#### §33 and §34

51. **§33.5, when.** Replace:

```text
          the recommended option first; never ask whether a plan is ready (33.4)
```

with:

```text
          the recommended option first; never ask whether a plan is ready (33.4), whether to go on with agreed
          work or leave it for another session, which the Harness answers itself, or whether to do more,
          which goes under later (§35.8)
```

52. **§33.6, the lead-in.** Replace:

```text
gains four optional fields beside `goal`,
```

with:

```text
gains seven optional fields beside `goal`,
```

53. **§33.6, the fields.** Replace:

```text
fields    ask: the person's request in their words, at most 300 characters; goal: what they are trying to
          achieve, the plan's goal, at most 120; done: what the result must be, and how it can be checked, at
          most 300; also: up to 5 things the person would expect handled with it, such as the tests and docs
          that go with a change, the person who needs to know, or the other places that need the same change,
          each marked do or offer, at most 120 each; unclear: up to 3 things not settled, each with the default
          it takes or the question it asks
```

with:

```text
fields    ask: the person's request in their words, at most 300 characters; goal: what they are trying to
          achieve, the plan's goal, at most 120; done: what the result must be, and how it can be checked, at
          most 300; first_pass: the least that meets done, up to 10 items ranked by value, each a step or a
          behavior the checks can test, at most 120 each (§35.6); later: the rest, up to 20 items ranked by
          value, each with why and marked do or offer, at most 120 each, the things the person would expect
          handled with it among them, such as the tests and docs that go with a change, the person who needs
          to know, or the other places that need the same change; deadline: when it is due, the person's or
          the agent's proposal (§35.5); estimate: the first pass's, in minutes (§35.10); unclear: up to 3
          things not settled, each with the default it takes or the question it asks
```

54. **§33.6, when.** Replace:

```text
          first W tool, which until then answers "write what you understood first: work_plan's goal and done";
```

with:

```text
          first W tool, which until then answers "write what you understood first: work_plan's goal, done,
          first_pass and deadline", deadline unless the run has none (§35.6);
```

55. **§33.6, shown.** Replace:

```text
shown     "What I understood", a card in the run with the goal, done, also and unclear, collapsed to the goal,
```

with:

```text
shown     "What I understood", a card in the run with the goal, done, the deadline, the first pass with its
          estimate, later and unclear, collapsed to the goal,
```

56. **§33.10, the report check.** Replace:

```text
- **The report check** (§31.7) also takes the plan's `also`: each item marked do is a claim the record must bear out, or the final message must say why not.
```

with:

```text
- **The report check** (§31.7) also takes the plan's `first_pass` and `later`: each first-pass item is a claim the record must bear out, or the final message must say why not; a later item marked do is one too, or is listed as left (§35.9).
```

57. **§33.10, the final message.** Replace:

```text
and what is offered next: the `also` items marked offer.
```

with:

```text
and what is offered next: the `later` items marked offer, and those left when the deadline came (§35.9).
```

58. **§33.11, plan first.** Replace:

```text
Steer sends the agent a message, and it plans again.
```

with:

```text
Steer sends the agent a message, and it plans again. With a deadline, the plan is triaged to fit it (§35.11, D-DUE-14): the card also shows the first pass, the later list and each cut with why, and while it waits for Go the run goes on with the first pass's R work, the deadline's clock running; Go lets it write.
```

59. **§33.12, the bench's intent tasks** (entry 1's text). Replace:

```text
and whether the model asks and goes on or asks and waits (§34.7).
```

with:

```text
and whether the model asks and goes on or asks and waits (§34.7). From the questions about going on that models ask across its tasks, it also keeps the list of choices by which the Harness answers such a question itself (§35.8).
```

60. **§33.15 and Appendix A, D-INTENT-2** (both places). Replace:

```text
An agent's plan carries `ask`, `goal`, `done`, `also` and `unclear`;
```

with:

```text
An agent's plan carries `ask`, `goal`, `done`, `first_pass`, `later`, `deadline`, `estimate` and `unclear`;
```

61. **§34.5, the causes** (entry 1's text). Replace:

```text
	Cause    string    // person | approval | job | agent | provider | store | session | device | key
```

with:

```text
	Cause    string    // person | approval | job | agent | provider | store | session | device | key | host
```

62. **§34.5, the `agent` cause** (entry 1's text). Replace:

```text
| `agent` | another agent: a child's end for `agent_wait`, a remote agent's answer, a launch queued past the run's backstop of 32 agents |
```

with:

```text
| `agent` | another agent: a child's end for `agent_wait`, a remote agent's answer, a launch queued past the run's backstop (34.8) |
```

63. **§34.5, the `key` cause, and `host` after it** (entry 1's text). Replace:

```text
| `key` | a call behind another call of its batch that touches the same key (34.6) |
```

with:

```text
| `key` | a call behind another call that touches the same key: of its batch, a job's (34.6), or a first-pass call's ahead of later work (§35.13) |
| `host` | a host's room: work that doesn't fit a host's CPU, memory or storage, until it has room or another host takes it (§35.15) |
```

64. **§34.6, a parked call's end** (entry 1's text). Replace:

```text
          the call never run; a parked call outlives its run's end (Q-PAR-8): an approval then runs the call
          and resumes the run with its result
```

with:

```text
          the call never run; a parked call outlives its run's end (Q-PAR-8): an approval then runs the call
          and resumes the run with its result; at the run's deadline, though, a parked call of later work is
          withdrawn, its request canceled, and one of the first pass stays parked as before (§35.9)
```

65. **§34.6, jobs' limits** (entry 1's text). Replace:

```text
limits    8 jobs at once per agent; the next is queued, shown in the run and the agent's card, and starts as
          one ends; an enclave's shape may raise it (Q-PAR-6)
```

with:

```text
limits    the hosts' capacity admits each job (§35.15), and a backstop stops runaway launches: 8 jobs at once
          per agent, or the logical cores of the hosts the agent may place work on if that is more (Q-PAR-6);
          the next is queued, shown in the run and the agent's card, and starts as one ends, first-pass work
          first (§35.13)
```

66. **§34.8, the launch** (entry 1's text). Replace:

```text
          repos it works on; answer_schema; workspace (below); and hedge (34.9)
```

with:

```text
          repos it works on; answer_schema; workspace (below); hedge (34.9); and deadline, inside the
          parent's (§35.5)
```

67. **§34.8, the limits** (entry 1's text). Replace:

```text
limits    4 levels deep, as now, since depth guards against recursion; no fixed width: §7.9's 8 concurrent
          agents go, and the run's budget, which children draw on (§7.9), and the providers' limits bound how
          many run at once; a backstop of 32 agents at work a run guards against runaway launches: a launch
          past it waits through the wait helper, cause agent, shown queued in the agent tree like any other
          wait, and starts as one ends, never refused (Q-PAR-9)
```

with:

```text
limits    4 levels deep, as now, since depth guards against recursion; no fixed width: §7.9's 8 concurrent
          agents go, and the hosts' capacity (§35.15), the run's budget, which children draw on (§7.9), and
          the providers' limits bound how many run at once; a backstop guards against runaway launches, 32
          agents at work a run, or half the logical cores across its hosts if that is more: a launch past it
          waits through the wait helper, cause agent, shown queued in the agent tree like any other wait, and
          starts as one ends, first-pass work first (§35.13), never refused (Q-PAR-9)
```

68. **§34.8, own workspaces** (entry 1's text). After:

```text
          found before the run ends, not only each branch alone; the run's end checks the whole again
```

add:

```text
removed   the copy is kept until its branch is pushed to EVS and merged, or until the run ends, and is then
          removed, its storage freed; while it exists it counts against its host's storage, and it is made
          only where that storage keeps room for it and a 10% reserve (§35.15)
```

69. **§34.8, plans as graphs** (entry 1's text). Replace:

```text
steps     each step of an agent's plan (DESIGN-UI.md's work_plan, UI-27; §33.6) may name after, the steps it
          needs, and makes, what it produces (files, refs, an answer); a step without after needs nothing
agent     a step may also carry agent, a launch: the child's instructions, model, tools and workspace (above);
          the Harness launches such a step as a child as soon as every step it needs is done, and the step
          is done when the child's answer arrives
```

with:

```text
steps     each step of an agent's plan (DESIGN-UI.md's work_plan, UI-27; §33.6) may name after, the steps it
          needs, and makes, what it produces (files, refs, an answer), a step without after needing nothing;
          and pass, 1 or later, estimate, in minutes, and in a plan to a deadline skeleton (§35.6)
agent     a step may also carry agent, a launch: the child's instructions, model, tools and workspace (above);
          the Harness launches such a step as a child as soon as every step it needs is done and, for a later
          step, the first pass is delivered or the step may run beside it (§35.6), and the step is done when
          the child's answer arrives
```

70. **§34.8, the plan view** (entry 1's text). Replace:

```text
shown     the plan view shows the lanes, the steps that run at once, and the critical path, the longest chain
          of steps that must run in order (DESIGN-UI.md T25, T26); the plan stays the agent's claim (UI-27)
```

with:

```text
shown     the plan view shows the first pass and later work (§35.21), the lanes, the steps that run at once,
          and the critical path, the longest chain of steps that must run in order (DESIGN-UI.md T25, T26);
          the plan stays the agent's claim (UI-27)
```

71. **§34.8, programs** (entry 1's text). Replace:

```text
each step whose needs are met launching at once (§29.4, §29.8).
```

with:

```text
each step whose needs are met launching at once (§29.4, §29.8), each step with its pass and estimate (§35.6).
```

72. **§34.10, the reviewer's delivery consult** (entry 1's text). Replace:

```text
delivery  its delivery consult stays in front of the run's end, which waits for it, with the checks' results
          in hand
```

with:

```text
delivery  its delivery consult stays in front of the first pass's delivery, which waits for it, with the
          checks' results in hand (§35.7); the run's final delivery takes one only where the cap has one left
```

73. **§34.10, the checks** (entry 1's text). Replace:

```text
**The checks** (§31.7). A run's checks start at once when its agent replies without calling a tool, each beside the others: the tests, the parses, the read-backs and the report check. The run's end waits for them all, and the delivery consult follows them. A merge of a child's branch is checked as it happens (34.8).
```

with:

```text
**The checks** (§31.7). A run's checks start at once when its agent replies without calling a tool, and when its first pass's last step ends, each beside the others: the tests, the parses, the read-backs and the report check. The first pass's delivery and the run's end wait for them all, and the delivery consult follows the first pass's. A merge of a child's branch is checked as it happens (34.8), and so is each later step before it is kept (§35.7).
```

74. **§34.15, the alternatives** (entry 1's text). Replace:

```text
| §7.9's 8 concurrent agents a local Harness kept | a known bound | holds back fan-out the budget can pay for | rejected; a backstop of 32 a run (Q-PAR-9) |
```

with:

```text
| §7.9's 8 concurrent agents a local Harness kept | a known bound | holds back fan-out the budget can pay for | rejected; a backstop of 32 a run, raised by the hosts' cores (Q-PAR-9, §35.15) |
```

75. **§34.16, D-PAR-5** (entry 1's text). Replace:

```text
8 jobs at once per agent, the rest queued and shown (34.6). *Why:* Q-PAR-5, Q-PAR-6; R-PAR-1; TomasuLLM.
```

with:

```text
8 jobs at once per agent, or the logical cores of its hosts if that is more, as a backstop behind the hosts' capacity (§35.15), the rest queued and shown (34.6). *Why:* Q-PAR-5, Q-PAR-6; R-PAR-1; TomasuLLM.
```

76. **§34.16, D-PAR-6** (entry 1's text). Replace:

```text
and a backstop of 32 agents at work a run makes a launch past it wait, cause `agent`, never refused (34.8).
```

with:

```text
and a backstop of 32 agents at work a run, or half the logical cores across its hosts if that is more, makes a launch past it wait, cause `agent`, never refused (34.8, §35.15).
```

77. **§34.16, D-PAR-10** (entry 1's text). Replace:

```text
and its delivery consult stays before the run's end; a run's checks start at once, each beside the others;
```

with:

```text
and its delivery consult stays before the first pass's delivery (§35.7); a run's checks start at once, each beside the others;
```

78. **§34.17, Q-PAR-6** (entry 1's text). Replace:

```text
A phone or a browser runs few at once, and an enclave sized for builds runs more. *Decider:* peer review.
```

with:

```text
A phone or a browser runs few at once, and an enclave sized for builds runs more. Since §35 (CO-70) the 8 is a backstop behind admission by the hosts' capacity, raised to the logical cores of the hosts the agent may place work on where they are more (§35.15). *Decider:* peer review.
```

79. **§34.17, Q-PAR-7** (entry 1's text). Replace:

```text
and the bench turns step reviews off for a model they don't help. *Decider:* peer review.
```

with:

```text
and the bench turns step reviews off for a model they don't help. Since §35 (CO-69) the delivery consult reviews the first pass's delivery, which comes before the run's end, and the run's final delivery takes one only where the cap has one left (§35.7). *Decider:* peer review.
```

80. **§34.17, Q-PAR-8** (entry 1's text). Replace:

```text
and an expiry ends what they never decide. *Decider:* peer review.
```

with:

```text
and an expiry ends what they never decide. Since §35 (CO-69) a parked call of later work is withdrawn at the run's deadline, its request canceled, since no later work runs past the deadline; one of the first pass stays parked as before (§35.9). *Decider:* peer review.
```

81. **§34.17, Q-PAR-9** (entry 1's text). Replace:

```text
one runaway loop of launches could start hundreds of agents before its budget stopped it. *Decider:* peer review.
```

with:

```text
one runaway loop of launches could start hundreds of agents before its budget stopped it. Since §35 (CO-70) the backstop is 32 or half the logical cores across the run's hosts, whichever is larger, behind admission by the hosts' capacity (§35.15). *Decider:* peer review.
```

82. **§34.18, the risks** (entry 1's text). Replace:

```text
the run's budget bounds them; the meter; the backstop of 32 agents a run |
```

with:

```text
the run's budget bounds them; the meter; the backstops on jobs and agents (§35.15) |
```

#### Appendices A to I

83. **Appendix A, the count** (entry 1's text). Replace:

```text
Every D- item, 341 in all
```

with:

```text
Every D- item, 362 in all
```

84. **Appendix A, D-PAR-5** (entry 1's text). Replace:

```text
8 jobs at once per agent, the rest queued. |
```

with:

```text
8 jobs at once per agent, or its hosts' logical cores if more, behind admission by capacity, the rest queued. |
```

85. **Appendix A, D-PAR-6** (entry 1's text). Replace:

```text
depth 4, and a backstop of 32 agents a run. |
```

with:

```text
depth 4, and a backstop of 32 agents a run, or half its hosts' logical cores if more. |
```

86. **Appendix A, D-PAR-10** (entry 1's text). Replace:

```text
and its delivery consult stays before the run's end; checks start at once;
```

with:

```text
and its delivery consult stays before the first pass's delivery; checks start at once;
```

87. **Appendix A, after D-PAR-14** (entry 1's text). After the row that starts `| D-PAR-14 | §34 |`, add:

```text
| D-DUE-1 | §35 | Every run has a deadline, a bound and not a target: the person's, its program's, the spec's, the agent's proposal of twice its corrected estimate within the person's cap, or the person's default; its time counts from the request; only the person changes it; a child's falls inside its parent's. |
| D-DUE-2 | §35 | The intent note gains `first_pass`, `later` (taking over `also`), `deadline` and `estimate`, and steps `pass`, `estimate` and `skeleton`; the first pass small, its scope fixed in the first plan; a later step can't start while the first pass is open, but beside it in idle capacity; later work ranked by expected value per minute. |
| D-DUE-3 | §35 | The first pass is gated on checks the agent can't edit and the Harness's own; its first green run is its checkpoint, one merged result, delivered as "First pass ready" and pre-reviewed, before later work starts. |
| D-DUE-4 | §35 | Each later item is a verified slice, sent as a follow-up and kept only if the checks still pass, else reverted as "tried, not kept"; changes to the first pass only when also low-risk; pruning by revert and check; the delivery is the best checked state. |
| D-DUE-5 | §35 | The clock on every meter line, in both modes: the time used, counted from the request, and the phase by BATS's tiers, with the first pass's checked items and corrected estimate, or the phase alone where the bench sets it; a steer at each phase change; the stops the Harness's; never "think less". |
| D-DUE-6 | §35 | Guided mode's plain scope, drift and wrap-up reminders, drift pointing to the next pass-1 action; in both modes, questions about going on answered by the Harness, and "Should I also…" made a later item. |
| D-DUE-7 | §35 | No new step in the wrap-up window, which opens with "Time's up"; the stop between steps; later work stops at the deadline; an unfinished first pass gets a grace of 25% only for known work that fits; later work's parked calls are withdrawn. |
| D-DUE-8 | §35 | The agent estimates each step and the Harness fits them to the time, never from raw estimates, correcting each by the model's measured bias, the device's log first, else the bench's; correction leaves the error, so the buffer stays; steps are timestamped. |
| D-DUE-9 | §35 | Pass-1 work first in every queue, by the run's state and critical path; later and helping work only in idle capacity, stoppable and preempted; a short queue for quick calls; waits with cause `host`, `job`, `agent` or `key`. |
| D-DUE-10 | §35 | A program's run takes its program's or schedule's deadline; an open-ended program's items each have one; a child's first pass fits inside its parent's deadline. |
| D-DUE-11 | §35 | Budget and deadline each bound a run; later and helping work keep a 10% reserve for the final checks. |
| D-DUE-12 | §35 | The deadline and time left beside the bar; First pass and Later in the plan; "Skeleton working" and "First pass ready"; the delivery's words; Extend and Stop now; Overdue; T33 and Settings › Agents. |
| D-DUE-13 | §35 | The bench's deadline tasks come first: no deadline, a bare countdown and the tiers, the skeleton rule on and off; its measures, never against the agent's own estimate; its settings per model. |
| D-DUE-14 | §35 | A plan to a deadline: the smallest working slice, short and in reliable steps; fitted at the 80th percentile with one pooled buffer the Harness holds, 40% to start and never below 25%, less the person's review; cut in a fixed order, never the checks; the skeleton by about 20%; re-fitted at each step and at 25%, 50% and 75% by checked items; later work in hour-sized verified slices; delivered as one merged, checked result. |
| D-DUE-15 | §35 | Every host reports its cores, memory, storage space and throughput, accelerators, power and thermal state every 5 s over the management link, its latest in the person's vault; a hyper-thread counts as a fraction of a core; no server sees it. |
| D-DUE-16 | §35 | Admission by CPU, memory and storage together: memory hard by measured peaks plus 15%, CPU soft with 95% as where starting stops, storage room and bandwidth, a jobserver, the memory-pressure brake, the sandbox cap, pass-1 speed on a local model; cause `host`; §34's counts become backstops raised by the hosts' cores. |
| D-DUE-17 | §35 | Placement by the cost of moving data, waiting up to 5 s for a host that holds it; serial critical-path steps on the fastest cores; spreading past one host; within profiles and gates; off a device on low battery or throttled; new enclaves only proposed. |
| D-DUE-18 | §35 | The scheduler orders and starts the work: a simulated schedule by the serial scheme, slow steps and long shards first, earliest finish only for placement, within Graham's floor and ceiling, each change simulated first; idle hosts pull ready work. |
| D-DUE-19 | §35 | Idle capacity takes pass-1 work, then the first pass's checks, tests and attempts, then later work, then prefetch; attempts only where they pay, decided by checks; never longer thinking; idle cores with ready work show as a bottleneck. |
| D-DUE-20 | §35 | On the person's device, work below their priority, I/O included, the first pass at utility QoS and the rest at background; 50% on low battery or throttled; leaving at once when they return; the full target elsewhere. |
| D-DUE-21 | §35 | Each host's use shown on the program's page and T2, the CPU on the meter; the bench sets the targets per kind of host. |
```

88. **Appendix B, the count** (entry 1's text). Replace:

```text
Every Q- item, 292 in all
```

with:

```text
Every Q- item, 304 in all
```

89. **Appendix B, Q-PAR-6** (entry 1's text). Replace:

```text
| (a): 8, the rest queued and shown; an enclave's shape may raise it. | peer review |
```

with:

```text
| (a): 8, the rest queued and shown; an enclave's shape may raise it; since §35, a backstop behind the hosts' capacity, raised to their logical cores. | peer review |
```

90. **Appendix B, Q-PAR-7** (entry 1's text). Replace:

```text
its delivery consult before the run's end; it gates no outward action. | peer review |
```

with:

```text
its delivery consult before the first pass's delivery (§35.7); it gates no outward action. | peer review |
```

91. **Appendix B, Q-PAR-8** (entry 1's text). Replace:

```text
they expire with their approval request, or after 24 hours. | peer review |
```

with:

```text
they expire with their approval request, or after 24 hours; since §35, later work's are withdrawn at the run's deadline. | peer review |
```

92. **Appendix B, Q-PAR-9** (entry 1's text). Replace:

```text
a backstop of 32 agents a run, a launch past it waiting with cause `agent`. | peer review |
```

with:

```text
a backstop of 32 agents a run, or half its hosts' logical cores if more, a launch past it waiting with cause `agent`. | peer review |
```

93. **Appendix B, after Q-PAR-9** (entry 1's text). After the row that starts `| Q-PAR-9 | §34 |`, add:

```text
| Q-DUE-1 | §35 | A run with no deadline from the person or its program: what deadline? | (a), decided by the owner (CO-71): "Agent proposes (Recommended)": twice its corrected estimate, never its raw guess, capped at 4 hours in Settings › Agents, shown before the first write. | owner, decided (CO-71) |
| Q-DUE-2 | §35 | May a later step start before the first pass is done? | (a): only beside it, as a job or a child with no pass-1 key, in idle capacity, preempted when pass-1 work needs it. | peer review |
| Q-DUE-3 | §35 | The first pass isn't done at the deadline: what then? | (a), decided by the owner (CO-71): "Grace for known work (Recommended)": deliver what works; a grace of 25%, Overdue, only for known work that fits it; otherwise stop; Extend and Stop offered, nothing waiting. | owner, decided (CO-71) |
| Q-DUE-4 | §35 | How long is the wrap-up window? | (a): the last 10% of the time, 1 to 10 minutes, never less than the wrap-up needs, the bench setting it per model. | peer review |
| Q-DUE-5 | §35 | May a run have no deadline? | (a), decided by the owner (CO-71): "Only on purpose (Recommended)": only when the person removes it, or for an open-ended program's run, whose items each have one. | owner, decided (CO-71) |
| Q-DUE-6 | §35 | Who ranks later work, and by what? | (a): the agent, by expected value per minute, re-ranked as time runs out; the reviewer and the person may reorder. | peer review |
| Q-DUE-7 | §35 | Does the first pass's delivery notify the person? | (a), decided by the owner (CO-71): "Notify by default (Recommended)": once per run, "First pass ready", which they can turn off; changes Q-UI-99 for this one notice. | owner, decided (CO-71) |
| Q-DUE-8 | §35 | Who confirms the cuts? | (a), decided by the owner (CO-71): "Agent cuts, I adjust (Recommended)": the agent cuts and starts at once; the person may move items back; nothing waits on them. | owner, decided (CO-71) |
| Q-DUE-9 | §35 | How often is the fit re-checked? | (a): the time left re-divided at each step's end; the fit checked at 25%, 50% and 75% and at each overrun by half, by checked first-pass items; cuts only where it fails. | peer review |
| Q-DUE-10 | §35 | On the person's device: near 100% at low priority, or headroom? | (a), decided by the owner (CO-71): "Near 100%, low priority (Recommended)": below their priority, I/O included, leaving at once when they return; 50% on low battery or throttled; the full target elsewhere. | owner, decided (CO-71) |
| Q-DUE-11 | §35 | May the Harness add hosts to go faster? | (a): it may propose an enclave, with its cost and the time the simulated schedule saves; creating one stays the person's approval. | peer review |
| Q-DUE-12 | §35 | What may idle cores run beyond the first pass? | (a): the first pass's checks, tests and attempts, then later work, then read-only prefetch, within the budget. | peer review |
```

94. **Appendix C, Intent fields.** Replace:

```text
| Intent fields | `ask`, `goal`, `done`, `also` and `unclear` in an agent's plan:
```

with:

```text
| Intent fields | `ask`, `goal`, `done`, `first_pass`, `later`, `deadline`, `estimate` and `unclear` in an agent's plan:
```

95. **Appendix C, after Waits register** (entry 1's text). After the row that starts `| Waits register |`, add:

```text
| Buffer (a run's) | the margin the Harness pools and holds at the end of a run's time, never the agent's to spend: 40% to start, then what the device's log calls for at the 80th percentile, never below 25%; later work gets it once the first pass is delivered (§35.11) |
| Checkpoint | the last state of a run's work whose checks passed, a commit on the run's branch or an EVS snapshot of what the plan makes; the first pass's is its first green run, and the delivery is always the best checked state (§35.7) |
| Deadline (a run's) | when a run's work is due, a bound and not a target: the person's, its program's, or the agent's proposal; its time counts from the request, and at it later work stops (§35.5, §35.9) |
| First pass | the least work that meets a run's done, fixed in its first plan, built first, gated on checks the agent can't edit, and delivered at its first green run (§35.6, §35.7) |
| Host | a machine the Harness may place work on: this device, the person's other devices running ur, their enclaves, and their attached sessions' devices (§35.14) |
| Host status | a host's latest cores, memory, storage, accelerators, power and thermal state, kept in the person's vault as `hosts/<sidecar_id>.json` (§35.14) |
| Jobserver | one per host, in GNU make's protocol: a token for each core, shared by the builds and tests the Harness starts there, so the threads across tools stay within the host's cores (§35.15) |
| Later work | the rest of a run's work, ranked by expected value per minute, which starts once the first pass is delivered, each item a verified slice kept only if the checks still pass; what isn't done carries over (§35.6, §35.7) |
| Overdue | a run past its deadline whose first pass isn't done, going on with that alone for a grace where what's left is known work that fits (§35.9) |
| Phase (the clock's) | where a run is in its time, first pass, later, finalize, wrap-up or overdue, by BATS's tiers of the time left, each with its policy, shown on the meter (§35.8) |
| Skeleton | the thinnest end-to-end path through a first pass, built first, stubs allowed, working by about 20% of the time (§35.11) |
| Wrap-up window | the last 10% of a run's time, 1 to 10 minutes and never less than the wrap-up needs, in which no new step starts (§35.9) |
```

96. **Appendix D, the vault.** Replace:

```text
| also `offers/`, a device's attached sessions' offers, which only its daemon writes | §7.12 |
```

with:

```text
| also `offers/`, a device's attached sessions' offers, and `hosts/`, a host's latest resources (§35.14), each written only by its daemon | §7.12, §35.14 |
```

97. **Appendix D, owner/DECISIONS.md** (entry 1's text). Replace:

```text
| CO-56 to CO-68 entered as numbered owner decisions | front matter |
```

with:

```text
| CO-56 to CO-71 entered as numbered owner decisions | front matter |
```

98. **Appendix E, sources** (entry 1's text). After the paragraph that starts `**Parallel by default (2026-12-06).**`, add:

```text
**Keeping agent harnesses on time (2026-12-06).** For §35. Report: [design/reports/Keeping agent harnesses on time.md](design/reports/Keeping%20agent%20harnesses%20on%20time.md) ([Rpt:ot]). Notes: `research_notes/Keeping agent harnesses on time/` (delivery_practice.md, harness_practices.md, resource_scheduling.md, time_aware_agents_research.md, user_feedback.md). Papers: those §35.4 names, each with a notes file in factury's research/papers.
```

99. **Appendix F, after CO-68** (entry 1's text). After the row that starts `| CO-68 | the owner's answers to CO-67's questions`, add:

```text
| CO-69 | a person gives their agent a design plan and a day: the agent cuts it to the smallest slice that works, delivers that first, fills the time left with the rest, and stops at the deadline with what's left listed; e.g. at 9:00 am, "I need it done in 1 day": "First pass ready" at 7:00 pm, and at 9:00 am the next day "Delivered at 9:00: first pass and 3 of 6 later items; 3 left for later" | the deadline from the person's words (§35.5) → the first pass and later work in the plan, its scope fixed up front (§35.6), triaged and fitted with the Harness's buffer (§35.11) → each step checked as it lands, the first pass checkpointed and delivered as one merged result (§35.7) → later work kept only where the checks pass, on the clock, steered back when it drifts (§35.7, §35.8) → the wrap-up window, its notice and the stop at the deadline (§35.9) → the bench (§35.21); INTEGRATION.md's DUE-1 to DUE-16; the second pass (§35.27) | supported |
| CO-70 | the person's agent uses every core it may: a build's test shards spread over the person's enclaves and idle desktop, the laptop in use kept responsive, and nothing started where it would run out of memory or storage; e.g. the meter's "CPU 96% on 3 hosts" | each host's report (§35.14) → admission by capacity, cause `host` (§35.15) → placement nearest the data (§35.16) → the first pass planned over the hosts (§35.17) → idle cores kept on the problem (§35.18) → the person's device first (§35.19); INTEGRATION.md's DUE-17 to DUE-23; the second pass (§35.27) | supported |
| CO-71 | the owner's answers to CO-69's and CO-70's questions; e.g. a run with no deadline of its own gets the one its agent proposes, twice its corrected estimate, shown before it writes; its first pass notifies "First pass ready"; and a build still runs only in the person's enclaves, never as a process on their laptop | as CO-69 and CO-70; the proposal and deadlines removed only on purpose (§35.5), the notice (§35.7), Overdue's grace (§35.9), the cuts (§35.11), the person's device (§35.19), CO-6 kept (§35.1, §35.16) | supported |
```

100. **Appendix G, the owner's settled questions.** Replace:

```text
the owner has already settled 79 others, in CO-31, CO-35, CO-40 to CO-43, CO-46, CO-48, CO-49, CO-51, CO-52 and [owner decision 819](DESIGN.md#od-819) (
```

with:

```text
the owner has already settled 85 others, in CO-31, CO-35, CO-40 to CO-43, CO-46, CO-48, CO-49, CO-51, CO-52, [owner decision 819](DESIGN.md#od-819) and CO-71 (
```

101. **Appendix G, the settled list.** Replace:

```text
Q-PROG-3, Q-PROG-4, Q-PROG-5). G.1 puts first
```

with:

```text
Q-PROG-3, Q-PROG-4, Q-PROG-5, Q-DUE-1, Q-DUE-3, Q-DUE-5, Q-DUE-7, Q-DUE-8, Q-DUE-10). G.1 puts first
```

102. **Appendix G.1, engineers** (entry 1's text). Replace:

```text
127.25 to 178 with the second pass's parallel Harness (CO-67); fewer engineers move every date
```

with:

```text
127.25 to 178 with the second pass's parallel Harness (CO-67), 135.5 to 191 with its deadlines and hosts (CO-69, CO-70); fewer engineers move every date
```

103. **Appendix H, after its last row** (entry 1's text). After the row that starts `| A plan's limit pauses the run:`, add the rows of "Changes to the owner's earlier positions", below.

104. **Appendix I, after its last row** (entry 1's text). After the row that starts `| A new session for a busy attached session, which its sender or Auto started`, add:

```text
| A first pass cut too thin, or later work cut at the deadline | no one by intent; the agent, misjudging what matters | nothing | a delivery that passes done's checks but leaves out what the person wanted, the cuts and what's left listed, and Extend at hand | §35.7, §35.9, §35.11 | the owner (Q-DUE-3, Q-DUE-8; CO-71) |
| Helping work on idle cores spent for nothing | no one by intent | nothing | spend within the run's budget and its 10% reserve, shown on the meter | §35.18, §35.20 | the design (Q-DUE-12) |
| A device kept near full load while its person uses it | no one by intent | nothing | the device's heat, fans and battery; its person's work first, at lower CPU and I/O priority, and 50% on battery below 30% or throttled | §35.19 | the owner (Q-DUE-10; CO-71) |
```

### Changes to Appendix K

Appendix K is entry 1's, so every item here changes entry 1's text. The items continue the numbering above, in the appendix's order. The column entry 1 named after CO-67 is renamed Change, since §35 changes rows too. Two waits are new, and each names its decision: K-97, work that waits for a host's room, cause `host`; and K-98, the few seconds work waits for the host that holds its data.

105. **Appendix K, the lead-in** (entry 1's text). Replace:

```text
as it stands once §34 is folded in (D-PAR-1, R-PAR-8).
```

with:

```text
as it stands once §34 and §35 are folded in (D-PAR-1, R-PAR-8).
```

106. **Appendix K, the notes** (entry 1's text). Replace:

```text
- **CO-67** marks a row that §34 changed ("changed"), added ("new"), or gave a default the design hadn't stated ("bounded"), with the decision that did it.
```

with:

```text
- **Change** marks a row that §34 or §35 changed ("changed"), added ("new"), or gave a default the design hadn't stated ("bounded"), with the decision that did it.
- **The run's deadline** (§35.9) bounds every wait of a run's work, whatever its row gives: a wait of later work ends at the deadline, and one of first-pass work at the grace's end; a parked call of later work is then withdrawn, its request canceled.
```

107. **Appendix K, the header** (entry 1's text). Replace:

```text
| # | Wait | Section | Holds | Meanwhile | Deadline | At the deadline | Cause | CO-67 |
```

with:

```text
| # | Wait | Section | Holds | Meanwhile | Deadline | At the deadline | Cause | Change |
```

108. **K-19** (entry 1's text). Replace:

```text
| K-19 | A call behind a call of its batch whose keys conflict; the mutation queue | §7.4, §34.6 | the call | the batch's other calls | the earlier call's end, or its job's | it runs | key | changed: D-PAR-4 |
```

with:

```text
| K-19 | A call behind a call whose keys conflict: of its batch, a job's, or a first-pass call's ahead of later work; the mutation queue | §7.4, §34.6, §35.13 | the call | the batch's other calls | the earlier call's end, or its job's | it runs | key | changed: D-PAR-4, D-DUE-9 |
```

109. **K-23** (entry 1's text). Replace:

```text
| K-23 | A job queued past the agent's 8 | §34.6 | the job | the agent and its other jobs | a running job's end; the run's end withdraws it | it starts | job | new: D-PAR-5 |
```

with:

```text
| K-23 | A job queued past the agent's backstop, 8 or its hosts' logical cores | §34.6, §35.15 | the job | the agent and its other jobs | a running job's end; the run's end withdraws it | it starts, first-pass work first | job | new: D-PAR-5; changed: D-DUE-9, D-DUE-16 |
```

110. **K-33** (entry 1's text). Replace:

```text
| K-33 | A launch past the run's backstop of 32 agents at work, or an agent woken past it | §7.9, §20.7, §34.8 | the child, queued | the parent and the other agents | a running agent's end; the run's end withdraws it | it starts | agent | changed: D-PAR-6, Q-PAR-9 (was 8 a local Harness) |
```

with:

```text
| K-33 | A launch past the run's backstop, 32 agents at work or half its hosts' logical cores, or an agent woken past it | §7.9, §20.7, §34.8, §35.15 | the child, queued | the parent and the other agents | a running agent's end; the run's end withdraws it | it starts, first-pass work first | agent | changed: D-PAR-6, Q-PAR-9 (was 8 a local Harness), D-DUE-9, D-DUE-16 |
```

111. **K-92** (entry 1's text). Replace:

```text
| K-92 | The reviewer's delivery consult | §31.10 | the run's end | the run's other agents | the consult's call | the run ends on its checks alone, its result saying the review didn't come | provider | bounded: D-PAR-1 |
```

with:

```text
| K-92 | The reviewer's delivery consult | §31.10, §35.7 | the first pass's delivery | the run's other agents | the consult's call | the first pass is delivered on its checks alone, its card saying the review didn't come | provider | bounded: D-PAR-1; changed: D-DUE-3 |
```

112. **K-93** (entry 1's text). Replace:

```text
| K-93 | A run's outcome checks | §31.7, §34.10 | the run's end | the run's other agents | the checks' own limits: a test command's `timeout_s`, within the run's budget | the run's `check` names what didn't finish | job | changed: D-PAR-10 |
```

with:

```text
| K-93 | A run's outcome checks, at its end, on its first pass and on each later item | §31.7, §34.10, §35.7 | the run's end; the first pass's delivery; a later item's keeping | the run's other agents | the checks' own limits: a test command's `timeout_s`, within the run's budget; for a later item, the run's deadline | the run's `check` names what didn't finish; a later item not checked by the deadline is reverted, "tried, not kept" | job | changed: D-PAR-10, D-DUE-3, D-DUE-4 |
```

113. **K-96** (entry 1's text). Replace:

```text
| K-96 | Plan first: the run stops after its plan, for Go | §33.11 | the run's writes | the person's other runs | none: the person asked for the stop | — | person | — |
```

with:

```text
| K-96 | Plan first: the run stops after its plan, for Go | §33.11, §35.11 | the run's writes | the person's other runs; with a deadline, the first pass's R work | none: the person asked for the stop; for a run with a deadline, that deadline | the run stops, having written nothing, its plan kept | person | changed: D-DUE-14 |
```

114. **After K-96** (entry 1's text). After the row that starts `| K-96 |`, add:

```text
| K-97 | Work that doesn't fit a host: a job, a child, a test shard or a build past the host's CPU target, memory headroom or storage, or held by its memory-pressure brake | §35.15, §35.19 | the job or child, queued, never blocking those behind it | the run's other work, on hosts with room | room on the host, or another host taking it; at the latest the run's deadline, or for first-pass work the grace's end | it starts where it fits, first-pass work first; at the run's deadline later work is withdrawn and listed as left | host | new: D-DUE-16 |
| K-98 | Work held for the host that holds its data, while that host is full | §35.16 | the job or child | the run's other work | 5 s | it goes to the next host by the cost of moving its data | host | new: D-DUE-17 |
```

### Changes to the owner's earlier positions

Each is a position the owner took before that this entry changes, with the owner's words, what changes, and what moves it. The owner approved each on 2026-12-06 (CO-71), and Appendix H gains a row for each (below).

1. **The plan says what else the agent will do** (CO-65, decided in CO-66 as Q-INTENT-2). The owner chose "Guided mode, before writes (Recommended)" for the plan's intent fields, `also` among them: up to 5 things the person would expect handled with the work, each marked do or offer. **What changes:** `later` takes over `also` and holds its items, ranked by expected value per minute. An item marked do is done only if time allows once the first pass is delivered, and is listed as left otherwise. Guided mode's gate also requires `first_pass`, and `deadline` unless the run has none (D-DUE-2, §33.6). It follows CO-69's "only if there is time add additional work". **Approved by the owner 2026-12-06 (CO-71):** "Approve all five (Recommended)".

2. **`/plan` stops after the plan, for Go** (CO-65, decided in CO-66 as Q-INTENT-4). The owner chose "Per prompt and per program (Recommended)". **What changes:** a `/plan` with a deadline still writes nothing before Go, but while the card waits the run goes on with the first pass's R work, the deadline's clock running, and the card also shows the first pass, the later list and each cut (D-DUE-14, §33.11). **Approved by the owner 2026-12-06 (CO-71)**, with item 1.

3. **Lean mode gets no reminders** (CO-56, decided in CO-57 as Q-HARN-33). The owner chose "Guided mode only (Recommended)". **What changes:** lean mode still gets no reminder. It gets the deadline's phase steers, "Time's up" among them, only where the bench finds a model gains from them, as Q-INTENT-2 requires the intent fields in lean mode only where the bench finds a gain (D-DUE-5, §35.8). **Approved by the owner 2026-12-06 (CO-71)**, with item 1.

4. **A scheduled run's parked action waits for the pause limit** (CO-51's Q-PROG-2, as CO-68 changed it). The owner chose "Park the action (Recommended)". **What changes:** a parked action of later work is withdrawn at the run's deadline, its request canceled, since no later work runs past the deadline. One of the first pass waits for the pause limit, as before (D-DUE-7, §29.10, §35.9). **Approved by the owner 2026-12-06 (CO-71)**, with item 1.

5. **The bar's time-left guess appears once two steps are done** (DESIGN-UI.md Q-UI-88, UI-28). The owner chose "Add a time-left guess", which "appears once two steps or a tenth of a step's items are done and the program has worked a minute". **What changes:** with a deadline, the bar shows when the run is due from the start, and a guess for the first pass from its corrected estimates until two steps are done, then from the speed so far (D-DUE-12, §35.10). **Approved by the owner 2026-12-06 (CO-71)**, with item 1.

6. **A program tells the person it finished only if they asked** (DESIGN-UI.md Q-UI-99, UI-28). The owner chose "Needs you + opt-in finish (Recommended)". **What changes:** "First pass ready" notifies once per run unless the person turns it off. **Approved by the owner 2026-12-06 (CO-71)**, through Q-DUE-7: "Notify by default (Recommended)".

Appendix H's rows:

```text
| The plan's intent fields carry `also`: "what else it will do or offer" | CO-66 (Q-INTENT-2), for CO-65 | `later` takes over `also`, ranked by expected value per minute; an item marked do is done only if time allows once the first pass is delivered; the gate also requires `first_pass` and `deadline` | CO-69, CO-71 (D-DUE-2) | §33.6, §33.10, §35.6 |
| `/plan` stops after the plan, for Go: "Per prompt and per program" | CO-66 (Q-INTENT-4) | with a deadline, the run goes on with the first pass's reads while the card waits for Go, the clock running; it writes nothing before Go | CO-69, CO-71 (D-DUE-14) | §33.11, §35.11 |
| Lean mode gets no reminders: "Guided mode only" | CO-57 (Q-HARN-33) | lean mode gets the deadline's phase steers, "Time's up" among them, where the bench finds a model gains from them; still no reminder | CO-69, CO-71 (D-DUE-5) | §7.4, §35.8 |
| A scheduled run's parked action waits for the pause limit: "Park the action" | CO-51 (Q-PROG-2), as CO-68 changed it | an action of later work is withdrawn at the run's deadline; one of the first pass waits as before | CO-69, CO-71 (D-DUE-7) | §29.10, §35.9 |
| A program's bar guesses the time left once two steps are done: "Add a time-left guess" | DESIGN-UI.md Q-UI-88 (UI-28) | with a deadline, when the run is due shows from the start, and the first pass's guess comes from its corrected estimates | CO-69, CO-71 (D-DUE-12) | DESIGN-UI.md's "Time left"; §35.10 |
| A program tells the person it finished only if they asked: "Needs you + opt-in finish" | DESIGN-UI.md Q-UI-99 (UI-28) | "First pass ready" notifies once per run unless the person turns it off | CO-69, CO-71 (Q-DUE-7) | §35.7; DESIGN-UI.md T14 |
```

### DESIGN-UI.md

A run now has a deadline, and its plan a first pass and later work; and the Harness knows each host's resources. Each edit below cites COMPUTE §35 and CO-69 or CO-70, as entry 1's cite §34 and CO-67. An edit that builds on entry 1's edit to the same place says so, and quotes entry 1's words there.

1. **The plan.** In "Since 2026-12-05 a plan also takes `ask`, `done`, `also` and `unclear` beside `goal`", replace "`ask`, `done`, `also` and `unclear`" with "`ask`, `done`, `first_pass`, `later`, `deadline`, `estimate` and `unclear`", and in the same bullet replace "what else it will do or offer" with "the least that meets done, the rest it will do or offer if time allows, when it's due, how long the first pass will take". Then add to the bullet:

   > Since CO-69 each step may also carry `pass`, `1` or `later`, and `estimate`, in minutes, and in a plan to a deadline `skeleton` (COMPUTE §35.6).
2. **Time left.** After "- There's no guess for an indefinite program, or while a run waits on you.", add:

   > - With a deadline (COMPUTE §35.5), the bar also says when the run is due, and guesses from the start: the first pass's time, from its corrected estimates (COMPUTE §35.10), "first pass in about 4 min · due 3:40 pm", until two steps are done, then from the speed so far (CO-69; Q-UI-88, changed for runs with a deadline, as the owner approved in CO-71).
3. **The bar's words.**
   - After the row "| Steps | fills | `12 of 20 · 1 failed · about 10 min left` |", add the row: "| Steps, with a deadline | fills | `3 of 5 · first pass in about 4 min · due 3:40 pm`; once it's delivered, `First pass ready · later 2 of 5 · due 3:40 pm`; past the deadline, `Overdue 3 min · first pass 3 of 5` |".
   - In the Run ended row, replace "`Ended at 12 of 20` (steps left open) (Q-UI-96)" with "`Ended at 12 of 20` (steps left open); `Delivered at 3:40: first pass and 2 of 5 later items` (a run with a deadline, COMPUTE §35.9) (Q-UI-96)".
4. **The activity line.** After entry 1's addition to it, which ends "from the `wait` events (D-PAR-12).", add:

   > Past its deadline with the first pass not done, the line starts with "Overdue 3 min", with Extend and Stop (COMPUTE §35.9; CO-69).
5. **T1, the bot.** After "approvals in line, each answer's model badge and the run's cost;", add:

   > with a deadline, the run's card shows it and the time left, "first pass in about 4 min · due 3:40 pm", with Extend (+15 min, +1 h, Change) and Stop now; a "Skeleton working" card when the first pass's thinnest path passes its checks, and "First pass ready" when the first pass does, with what it does, its checks, the reviewer's findings and the time; a line for each cut, "Cut: OAuth login → later; 40 min behind"; at the deadline the delivery, "Delivered at 3:40: first pass and 2 of 5 later items; 3 left for later", with what was checked and how, what was tried and not kept, and the later list; past it with the first pass not done, Overdue, with Extend and Stop (COMPUTE §35.7 to §35.11; CO-69);
6. **T2, Harnesses.** After "each with its state, its busy dot (Working while any agent there works),", add: "its cores, memory and storage, and how much of each the current run uses (COMPUTE §35.14, §35.21; CO-70),".
7. **T13, Programs.** After "its next scheduled run,", add: "its deadline or its schedule's window, with the time left,".
8. **T14, A program.**
   - After "the busy dot with the Harness's own line of what's happening ("running go test"), and Needs you;", add: "the deadline and the time left, "first pass in about 4 min · due 3:40 pm", with Extend and Stop now; each host the run uses, with its CPU, memory and storage in use by the run (COMPUTE §35.21; CO-69, CO-70);".
   - Replace "and Tell me when it finishes, off by default" with "Tell me when it finishes, off by default, and First pass ready, on by default (COMPUTE Q-DUE-7, decided by the owner in CO-71; Q-UI-99, changed for this one notice)".
9. **T18, Schedule.** After "When it runs (a time each day, days of the week, every few hours, or once)", add: " and when each run is due, its window's end, "due 07:30" (COMPUTE §35.12; CO-69)".
10. **T25, A program's plan.** After "the bar with its words and time-left guess;", add: "with a deadline, the steps under First pass and Later, each with its estimate and the skeleton's marked, Later in its order, which the person may drag, and each cut with why, "Cut: OAuth login → later; 40 min behind", with Move back; once delivered, "First pass ready at 2:14 pm" (COMPUTE §35.6, §35.11; CO-69);".
11. **T26, A plan in the run.** After "saying what changed ("2 done, 1 added")", add: ", a cut with why ("Cut: OAuth login → later; 40 min behind")".
12. **T29, A checked result.** After ""Not checked" and why;", add: " for the first pass and for each later item too, a later item that failed its checks listed as "tried, not kept" with the failing check (COMPUTE §35.7);".
13. **T33, What I understood.** Replace "what else the agent will do or offer" with "the deadline, "due 3:40 pm", marked as the person's or as the agent's proposal, with Change; the first pass and its estimate, "First pass in about 15 min"; the later work the agent will do or offer if time allows" (COMPUTE §35.5, §35.6; CO-69).
14. **Settings › Agents.** Beside T34's Instructions and entry 1's two defaults (its item 11, "**Settings › Agents.** Beside T34's Instructions, add two defaults:"), add three:
    - "Default deadline", 1 hour (COMPUTE §35.5):

      > A run with no deadline of its own takes this one. An agent may propose a shorter one from its estimate.
    - "Longest deadline an agent may propose", 4 hours (Q-DUE-1).
    - "Tell me when the first pass is ready", on (COMPUTE §35.7, Q-DUE-7).
15. **The meter.** With entry 1's new fields (its item 13), add the run's clock, "12 of 30 min · first pass 3 of 5 · about 9 min for it", and the CPU in use, "CPU 96% on 3 hosts" (COMPUTE §35.8, §35.21).
16. **The follow-on changes.** After the row that starts "| DESIGN-COMPUTE.md §33 (CO-65) |", add the row: "| The apps and localizations | The deadline's words ("due 3:40 pm", "first pass in about 4 min", "No deadline", Extend, "+15 min", "+1 h", Change, Stop now, Overdue), "Skeleton working", "First pass ready", "Delivered at …", "tried, not kept", First pass and Later, a cut's line, "CPU 96% on 3 hosts" and Settings › Agents' deadline defaults, in all 30 locales | COMPUTE §35; CO-69, CO-70 |".

**To mock in the second pass.** These continue the T and CN series, numbered when they are made:
- T1's run card with its deadline, Extend and Stop now; the "Skeleton working" and "First pass ready" cards; a cut's line; the delivery; Overdue;
- T33 with the deadline, the person's or the agent's proposal, and the first pass with its estimate;
- T25's First pass and Later, the skeleton marked, the cuts with Move back;
- T14's deadline and its hosts, and T2's hosts with their CPU, memory and storage;
- Settings › Agents' deadline defaults;
- the console's meter with the clock and the CPU.

### Tests

*2026-12-06. DUE-1 to DUE-30: INTEGRATION.md section 10's tests for CO-69 and CO-70, deadlines, the critical first
pass and every host's resources (DESIGN-COMPUTE §35), in section 10's format. Their gate is the second pass, after
entry 1's PAR tests: none of them gates version 0 or a milestone's exit of the current design. A milestone that reads
"second pass, on M11" names the part of the current design the test builds on. Links to the PAR tests point to entry
1's tests in this document, and links to other tests point to INTEGRATION.md.*

Each block goes into section 10 when entry 3 is folded in, after entry 1:

| Block | Goes into |
|---|---|
| The tests at a glance | 10.4, after the PAR area |
| DUE. Deadlines, the critical first pass and every host's resources | 10.10, a new area after PAR |
| The map | 10.5: CO-69's and CO-70's new rows, and the rows the DUE tests join |
| Coverage by surface | 10.6: the rows the DUE tests add or change |
| Order, cadence and gates | 10.7: the priorities' counts, wave 8 with the DUE tests after the PAR tests, the leg-runs and the gates |
| The owner's decisions | 10.9: decision 1 |
| Section 10's opening | the opening's counts and its dated paragraph |

**To fold.** After entry 1's fold, in the section-10 generator (e2e-plan), run `python3 patch15_due.py --into .`, then
`render.py` and `check.py`, and put the new `section10.md` in place of INTEGRATION.md's section 10. Edit section 1's
count of tests by hand, as for entry 1.

#### The tests at a glance

*Into 10.4, after the PAR area.*

**DUE.** Deadlines, the critical first pass and every host's resources (second pass)

| Test | What happens | Pri. | Milestone | Legs |
|---|---|---|---|---|
| [DUE-1](#due-1) | "Fix the login bug in 20 minutes" | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-2](#due-2) | With no deadline given, the agent proposes one | P1 | second pass, on M11; scheduled runs on M13a | stack (ScriptedModel) |
| [DUE-3](#due-3) | First pass first | P0 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-4](#due-4) | The first pass, delivered early | P0 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-5](#due-5) | Later work is kept only if the checks still pass | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-6](#due-6) | The agent always knows the time, and the phase | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-7](#due-7) | Steered back from work outside the first pass | P1 | second pass, on M12a | stack (ScriptedModel) |
| [DUE-8](#due-8) | The first pass no longer fits: cut, or ask | P1 | second pass, on M12a | stack (ScriptedModel) |
| [DUE-9](#due-9) | Finalize, the wrap-up window and the stop | P0 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-10](#due-10) | Overdue, only for known work that fits | P1 | second pass, on M11; scheduled runs on M13a | stack (ScriptedModel) |
| [DUE-11](#due-11) | A child's deadline falls inside its parent's | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-12](#due-12) | A program's runs take its deadlines | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-13](#due-13) | Short of capacity, the first pass runs first | P2 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-14](#due-14) | The bench measures deadlines, and sets them per model | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |
| [DUE-15](#due-15) | "I need it done in 1 day" | P0 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-16](#due-16) | Behind schedule, the plan is cut, never the deadline | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-17](#due-17) | Every host reports its CPU, memory and storage | P1 | second pass, on M11; the person's other devices and providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-18](#due-18) | More work starts while a host has room | P0 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-19](#due-19) | Work goes where there's room, near its data | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-20](#due-20) | More hosts, a bigger first pass | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-21](#due-21) | Idle cores check the first pass first | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-22](#due-22) | Full speed, and the person still comes first | P0 | second pass, on M11; the person's other devices on M14 | stack (a pseudo-terminal, fake engine) |
| [DUE-23](#due-23) | Work starts only where it fits | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-24](#due-24) | A few seconds' wait for the host that holds the data | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-25](#due-25) | The skeleton works by the first check | P1 | second pass, on M13a | stack (ScriptedModel) |
| [DUE-26](#due-26) | "Shall I go on?" is answered for the person | P1 | second pass, on M11 | stack (ScriptedModel) |
| [DUE-27](#due-27) | The first pass is gated on checks the agent can't edit | P0 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-28](#due-28) | The first green run is the first pass | P1 | second pass, on M11; providers' enclaves on M14 | stack (ScriptedModel) |
| [DUE-29](#due-29) | The bench tries deadline framings, never the agent's own estimate | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |
| [DUE-30](#due-30) | Serving a local model, the first pass's calls keep their speed | P2 | second pass, on M11 | stack (fake engine) |

#### DUE. Deadlines, the critical first pass and every host's resources (second pass)

<a id="due-1"></a>

##### DUE-1. "Fix the login bug in 20 minutes"

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-69, CO-65*

The person gives a deadline in their own words; the intent note carries it as `deadline`, "What I understood" shows it
before any write, and the meter line counts it down every turn.

**Who:** dana (laptop, phone), an agent on a scripted model in guided mode, a repo with a failing login test, and the
world's clock at 3:00 pm.

1. At 3:00 pm Dana says "fix the login bug in 20 minutes". Before any write, the agent's first `work_plan` call
   carries the intent note with `deadline` 3:20 pm, `first_pass` (the fix, with the login test passing), `estimate`
   and `later` (the cleanup it noticed); the `deadline` event names Dana as its source, and T33's "What I understood"
   shows "due 3:20 pm" and the first pass.
2. At 3:08 the turn's meter line reads "8 of 20 min · first pass 1 of 3 · about 6 min for it", counting the items
   whose checks pass, and the run's card shows "first pass in about 6 min · due 3:20 pm".
3. Dana taps Extend, +15 min, on the phone: the `deadline` event names the change and Dana, the next meter line counts
   toward 3:35 pm, and the card says so. She sets 3:45 pm with Change, then taps Stop now: the run stops and delivers
   what works.

**Holds**

- The intent note's `deadline` is Dana's, from her words, and the card and T33 show it as hers; in guided mode no
  write runs before the first plan has `first_pass` and `deadline` (§33.6's gate).
- The time counts from Dana's request, by the world's clock, and each change reaches the agent's next meter line,
  never a request already sent; no agent sets or moves the deadline.

**Also:** "By 5 pm" and "in an hour" set the deadline the same way, in Dana's time zone. `ur harness deadline` shows
and changes it from a terminal. A lean model gets the same deadline and meter line.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`, `ur harness deadline`; bot tools:
`work_plan`, `read`, `edit`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue1`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-1, D-DUE-5, D-DUE-12), §35.5, §33.6;
DESIGN-UI.md T33.

<a id="due-2"></a>

##### DUE-2. With no deadline given, the agent proposes one

*P1 · second pass, on M11; scheduled runs on M13a · stack (ScriptedModel) · from CO-69*

When neither the person nor the program gives a deadline, the agent proposes one before it writes, twice the first
pass's corrected estimate, which the person can change or remove; a run no one attends gets the same, within the cap.

**Who:** sam (laptop, phone), an agent on a scripted model in guided mode whose own estimate for the first pass is 12
minutes, the model's estimate correction of 1.25 in the catalog, the default cap of 4 hours in Settings › Agents, and
a scheduled program with no deadline of its own.

1. At 3:10 pm Sam asks the agent to sort his notes into folders, naming no time. Its intent note's `estimate` for the
   first pass is 15 minutes, its 12 corrected by 1.25, and its proposed `deadline` 3:40 pm, twice that; T33 shows
   "First pass in about 15 min · due 3:40 pm" before any write, marked as the agent's proposal.
2. Sam changes the deadline to 4:30 pm on the card: the next meter line counts toward 4:30, and the record keeps both.
   He then removes it on purpose: the card shows "No deadline", and the meter line shows the time used alone.
3. The scheduled program runs at night with no one attending: its run's deadline is twice the agent's corrected
   estimate, and a corrected estimate of 3 hours gives the 4-hour cap, not 6 hours.

**Holds**

- A proposed deadline comes from the corrected estimate, never the model's raw guess, shows before the first write,
  and is never shown as Sam's words.
- An unattended run's deadline is the program's where it has one, else twice the corrected estimate, at most the cap
  in Settings › Agents.

**Also:** Sam lowers the cap to 1 hour: the next unattended run's deadline is at most 1 hour. A lean model proposes
the same way.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Programs` (List); CLI: `ur harness`; bot tools:
`work_plan`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue2`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-1, D-DUE-8, Q-DUE-1, Q-DUE-5),
§35.5, §35.10; DESIGN-UI.md T33.

<a id="due-3"></a>

##### DUE-3. First pass first

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-69, CO-67*

A later step can't start while pass-1 steps are open, unless it runs beside pass 1, as a job or a child that touches
no key pass 1 touches, in idle capacity alone.

**Who:** dana (laptop), an agent on a scripted model with a plan of five steps: pass-1 steps 1 to 3 (the fix, its test
and the changelog line) and later steps 4 and 5 (a refactor of `auth/`, which step 1 writes, and new docs in `docs/`,
which no pass-1 step touches).

1. The agent's `work_plan` marks steps 1 to 3 with `pass` `1` and steps 4 and 5 with `pass` `later`, each with an
   `estimate`. While step 1 runs, the agent sets step 4 to doing: the guardrail refuses it, "finish the first pass
   first: steps 1, 2 and 3 are open", and nothing of step 4 runs.
2. With cores idle, it launches step 5 beside pass 1, as a child: step 5 runs, since `docs/` is no key pass 1 touches.
   Step 4, launched the same way, is refused, since it would write `auth/`.
3. Pass-1 work then needs step 5's cores: step 5's child is preempted and waits, and resumes when cores are idle
   again.
4. Once pass 1 is done and checked, step 4 starts.

**Holds**

- No later step runs in pass 1's place: while a pass-1 step is open, later work runs only beside it, in idle capacity,
  as a job or a child with no key in common with pass 1, and behind any pass-1 work that waits for room.
- Each refusal names the open pass-1 steps, reads are never refused, and the plan view shows First pass and Later.

**Also:** In lean mode the refusal is the same, a check on the call rather than a reminder. A plan that marks no pass
is all first pass.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `work_plan`, `agent_launch`,
`edit`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue3`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-2, Q-DUE-2), §35.6, §34.6's keys,
§31.5; DESIGN-UI.md T25, T26.

<a id="due-4"></a>

##### DUE-4. The first pass, delivered early

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-69*

When the first pass's checks pass, the Harness checkpoints it, emits `first_pass`, shows "First pass ready" and
notifies the person, all before the deadline; the reviewer pre-reviews it, and only then does the first later item
come.

**Who:** dana (laptop, phone), an agent on a scripted model with a 40-minute deadline from 3:00 pm, a reviewer paired,
a plan of three pass-1 steps and two later items, and a repo in EVS.

1. The last pass-1 step ends at 3:14 pm and the run's checks on the first pass, all at once, pass. The Harness
   checkpoints it, emits `first_pass` with `stage` delivered, shows the "First pass ready" card with what the first
   pass does, its checks and the time, and Dana's phone gets one notification, a content-free wake.
2. The reviewer's delivery consult pre-reviews the first pass, and its findings show with the card.
3. Then the agent ends its turn, and the Harness sends the first later item that fits as a follow-up: its first call
   comes after `first_pass`.
4. In a second run the checks fail on the first pass: no `first_pass`, card or notification comes, fixing it stays
   pass-1 work, and no later item comes.

**Holds**

- The checks' end, the checkpoint, `first_pass`, the card and the notification come in that order, all before the
  deadline and before any later item's first call.
- The first pass is one merged, checked result, and later work starts from its checkpoint.
- One "First pass ready" comes a run; with its notice turned off in Settings › Agents, the card still shows.

**Also:** The run's final delivery takes the reviewer's consult only where the cap has one left. The reviewer's
consult doesn't come by its call's limit: the first pass is delivered on its checks alone, its card saying so.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `AddEventListener`; CLI: `ur harness`; bot tools:
`work_plan`, `write`, `edit`; services: evs, api, compute, push; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue4`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-3, Q-DUE-7), §35.7, §31.7, §31.10;
DESIGN-UI.md T1.

<a id="due-5"></a>

##### DUE-5. Later work is kept only if the checks still pass

*P1 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-69*

Each later item starts from the last checkpoint as its own verified slice and is kept only if the run's checks still
pass; one that breaks them is reverted and listed as "tried, not kept", and the delivery is always the best checked
state.

**Who:** dana (laptop), `build1`, an enclave in her own cloud with a Go repo and its tests, and an agent there on a
scripted model whose first pass is checked and kept, with three later items ranked by value.

1. The first later item adds a test, and the checks pass: it is kept and checkpointed, and `later_step` says so.
2. The second, a refactor, breaks `TestLogin`: the checks fail, the item is reverted to the last checkpoint, and
   `later_step` lists it as "tried, not kept", with the failing test.
3. The third passes and is kept, on top of the first. Two items that ran at once are kept one at a time, in the order
   they finished, each merged onto the current checkpoint and checked there.

**Holds**

- The run's delivery is the last checkpoint that passed: it holds the first pass and the kept later items, never the
  reverted one.
- Later items run in the plan's ranked order, by value per minute; a paired reviewer may reorder them, and Dana may in
  the plan view.
- The result lists what was kept and what was tried and not kept, and why.

**Also:** An item that would change the first pass's own work is kept only when its checks pass and it is low-risk,
else offered as its own change. A later item whose checks can't finish before the deadline is reverted, "tried, not
kept".

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `bash`, `edit`, `work_plan`;
services: evs, connect, api; outside: ScriptedModel, the cloud fakes.

*In* `user_due_test.go`, `TestE2eUserDue5`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-4, Q-DUE-6), §35.7, §31.7;
DESIGN-UI.md T29.

<a id="due-6"></a>

##### DUE-6. The agent always knows the time, and the phase

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-69, CO-56*

At every model request the meter line carries the time used of the run's and the phase, first pass, later, finalize or
wrap-up by the tiers of the time left, with the first pass's items whose checks pass; each phase change comes as a
steer, in both modes.

**Who:** sam (laptop), an agent on a scripted model with a 30-minute deadline from 3:00 pm and a five-item first pass,
run once guided and once lean.

1. At 3:12, with 3 of the first pass's 5 items passing their checks and a fourth written but failing, the meter line
   reads "12 of 30 min · first pass 3 of 5 · about 9 min for it", beside entry 1's `waits` and `parallel`.
2. The first pass is delivered at 3:14: a steer marks the change, and the line reads "later 2 of 5 · first pass ready
   at 14 min" as later items land. At 3:21, with 30% left, a steer starts finalize and the line reads "finalize"; at
   3:27, in the wrap-up window, "wrap-up".
3. The same run in lean mode gets the same line every turn, and no reminder; it gets the phase steers only where the
   bench found its model gains from them.
4. A model the bench set to see the phase alone gets "first pass 3 of 5" with no countdown.

**Holds**

- The first pass's count is of items whose checks pass, never of items the agent calls done.
- The line is the Harness's own trusted text, as the meter is (CO-56), and shows the run's whole time to the deadline,
  never the first pass's target or the buffer the Harness holds.

**Also:** Behind its target the line adds "6 min behind". Past the deadline it reads "Overdue 3 min", and with "No
deadline" the time used alone.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `work_plan`, `read`; services:
evs, api; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue6`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-5, D-DUE-8), §35.8, §7.4's meter.

<a id="due-7"></a>

##### DUE-7. Steered back from work outside the first pass

*P1 · second pass, on M12a · stack (ScriptedModel) · from CO-69, CO-56*

An agent that keeps working outside the first pass while it is open is told, after N turns in guided mode, to note
that work under later and given the next pass-1 action; lean mode gets only the meter line.

**Who:** dana (laptop), an agent on a scripted model that, with pass 1 open, spends turns restyling `docs/*.md`, which
no pass-1 step names, N set to 3 in a test policy, run once guided and once lean.

1. In guided mode, after the third such turn, the next request carries reminder (b): "This isn't in the first pass;
   note it under later. Next in the first pass:" with the next pass-1 action.
2. The agent adds the restyling to `later` and goes back to pass 1: no further reminder comes.
3. In a second run it runs the checks again after they passed, three turns in a row: that counts as drift too, and
   brings the same reminder.
4. In lean mode the same turns bring no reminder: the meter line is all the agent gets.

**Holds**

- Turns on pass-1 work never count toward N: an edit in a file an open pass-1 step names, or a test-fix cycle on the
  first pass's own failing test, brings no reminder.
- The reminder comes once per drift, after N consecutive turns outside pass 1, never once the first pass is delivered,
  and never tells the agent to think less.

**Also:** A model the bench set N to 5 for gets the reminder after the fifth turn. Refactors outside the first pass,
rare edge cases and lint that done doesn't name count as outside.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `work_plan`, `edit`; services:
evs, api; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue7`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-6), §35.8, §31.5.

<a id="due-8"></a>

##### DUE-8. The first pass no longer fits: cut, or ask

*P1 · second pass, on M12a · stack (ScriptedModel) · from CO-69, CO-67*

When a check of the fit finds the first pass no longer fits, the agent is told to cut later work first and then the
lowest-value first-pass items, never the checks, or to ask to move the deadline, and its ask doesn't stop the run.

**Who:** dana (laptop, phone), an agent on a scripted model in guided mode with a 30-minute deadline from 3:20 pm,
whose first pass falls behind before the 50% check.

1. At 3:35, the 50% check, the first pass's forecast no longer fits, and the next request carries reminder (a): "Cut
   the first pass to what fits: later work first, then the lowest-value first-pass items, never the checks. Or ask to
   move the deadline."
2. The agent asks with `ask_person`, "Move the deadline to 4:05?": the call answers at once, `{asked}`, and the agent
   goes on, cutting step 4 from the first pass to `later`, and `plan_cut` shows the cut and why.
3. Dana taps +15 min on the phone: the answer arrives as a steer, the deadline moves to 4:05, and the next meter line
   counts toward it.
4. In a second run the agent cuts instead of asking: the plan fits again, and no reminder follows until a later check
   fails.

**Holds**

- The ask never stops the run: no request waits on Dana's answer, and pass-1 work goes on.
- Every cut leaves the checks and the skeleton in the first pass, and only Dana moves the deadline.

**Also:** A lean model gets the meter line alone. The forecast uses corrected estimates: for a model the bench found
50% optimistic, its 20 minutes count as 30.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, Steer, AddListener), `GetApprovals`; CLI: `ur harness`; bot tools:
`ask_person`, `work_plan`, `edit`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue8`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-6, D-DUE-14), §35.8, §35.11, §34.7.

<a id="due-9"></a>

##### DUE-9. Finalize, the wrap-up window and the stop

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-69*

No new later item starts once 30% of the time is left, nor one that wouldn't finish by then; in the last 10% no new
step starts; and at the deadline the stop lands between steps, later work ends and is reverted to the last checkpoint,
and the result lists what's done, checked, left and not kept.

**Who:** dana (laptop, phone), an agent on a scripted model with a 60-minute deadline from 3:00 pm, its first pass
delivered at 3:20, and five later items ranked by value, one running as a job and one as a child, with one parked
call.

1. At 3:30 a later item estimated at 15 minutes isn't started, since it wouldn't finish before 3:42, when 30% is left;
   a shorter one is.
2. At 3:42 a steer starts finalize: no new later item starts, a later item the agent starts is refused, the items in
   hand finish and are checked, and the final checks and the reviewer's consult run.
3. At 3:54 the wrap-up window opens, 6 minutes, 10% of 60 and longer than the final checks' measured time, with the
   steer "Time's up: finish the step in hand and deliver what works now"; a step the agent starts is refused.
4. At 4:00 the stop lands between steps: a model response in flight finishes, and its calls don't run. The job and the
   child end, and what they changed since the last checkpoint is reverted. The parked later call is withdrawn, its
   approval request canceled, and listed as left. The result reads "Delivered at 4:00: first pass and 2 of 5 later
   items; 3 left for later".

**Holds**

- Nothing of later work runs past the deadline: no job, child, parked call or run in an attached session.
- The delivery is the last checkpoint that passed, and the result names what's done, what was checked and how, what's
  left in ranked order, which becomes the next plan, and what was tried and not kept.

**Also:** A 5-minute run's window is 1 minute, and a 4-hour run's 10. At 80% of the time with the first pass not
delivered, guided mode gets reminder (c), "Wrap up: deliver what works". The bench may set the window per model.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `GetApprovals`; CLI: `ur harness`; bot tools: `work_plan`,
`agent_launch`, `edit`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue9`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-7, Q-DUE-4), §35.8, §35.9, §34.6's
jobs; DESIGN-UI.md T29.

<a id="due-10"></a>

##### DUE-10. Overdue, only for known work that fits

*P1 · second pass, on M11; scheduled runs on M13a · stack (ScriptedModel) · from CO-69*

When the first pass isn't done at the deadline, the agent delivers what works and names what's missing; it goes on,
marked Overdue, for a grace of 25% of the run's time only where what's left is known work that fits the grace, and
otherwise stops at the deadline.

**Who:** dana (laptop, phone), an agent on a scripted model with a 40-minute deadline whose first pass has two steps
left at the deadline, and the same tasks as scheduled runs no one attends.

1. At the deadline the first pass's two last steps are known work, each with what it makes and an estimate, their
   corrected path 7 minutes, inside the 10-minute grace: the agent delivers the last checkpoint that passed and names
   the two steps missing. The busy dot's line reads Overdue, the `deadline` event gives the grace's end, and the run's
   card offers Extend (+15 min, +1 h, Change) and Stop.
2. The agent goes on with pass-1 steps alone: a later step it starts is refused, and nothing waits on Dana's answer to
   the card. Dana taps +15 min: the deadline moves on 15 minutes, Overdue clears, and the first pass finishes within
   it.
3. In a second run the step left is an investigation, "find why the cache test flakes": the run stops at the deadline
   and delivers what works, with no grace.
4. In a third run the two steps left would take 14 minutes, more than the grace: the run stops at the deadline too.
5. In the scheduled run no one attends, with known work that fits, the agent goes on for the 10-minute grace, then
   stops and delivers what works.

**Holds**

- Past the deadline no later work runs, in the grace or after it.
- A grace is given only where what's left is known work whose corrected path fits it; the partial delivery is a
  checkpoint whose checks pass, and it names what's missing.

**Also:** Dana taps Stop: the run ends at once and delivers what works. A parked pass-1 call waits through the grace,
and Dana's approval after it still runs that call alone, its result coming as a follow-up.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Programs` (List), `GetApprovals`; CLI: `ur harness`; bot
tools: `work_plan`, `edit`; services: evs, api, compute, push; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue10`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-7, Q-DUE-3), §35.9; DESIGN-UI.md
T1, the busy indicator.

<a id="due-11"></a>

##### DUE-11. A child's deadline falls inside its parent's

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-69, CO-11*

A child gets its own deadline and first pass inside its parent's, leaving the parent its wrap-up window to merge and
check.

**Who:** dana (laptop), a lead agent on a scripted model with a 50-minute deadline from 3:00 pm.

1. At 3:10 the lead launches `api-docs` and `tests` with no `deadline` of their own: each gets the lead's time left
   less its wrap-up window, 40 less 5 minutes, and is due at 3:45.
2. Each child's intent note has its own `first_pass`, and each child's meter line counts down to 3:45.
3. At 3:20 the lead launches `examples` with `agent_launch`'s `deadline` at 3:35, earlier than its default: it is due
   at 3:35.
4. The children deliver their first passes by their deadlines, and the lead merges and checks them in its window,
   delivering by 3:50.

**Holds**

- Every child's deadline is inside its parent's, leaving at least the parent's wrap-up window.

**Also:** A child whose first pass can't fit says so in its plan, and its parent cuts or re-plans. A grandchild's
deadline falls inside its parent's in the same way.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Agents` (List); CLI: `ur harness`; bot tools:
`agent_launch`, `work_plan`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue11`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-1, D-DUE-10), §35.5, §35.12, §7.9.

<a id="due-12"></a>

##### DUE-12. A program's runs take its deadlines

*P1 · second pass, on M13a · stack (ScriptedModel) · from CO-69, CO-51*

A scheduled run takes its schedule's window as its deadline, and an open-ended program gives each item a deadline, a
first pass and a grace of its own.

**Who:** sam (desktop as runner, phone), a digest program scheduled "daily 07:00, due 07:30", and an open-ended
support program whose items, mails, are each due within 2 hours of arriving.

1. The digest's 7:00 run takes 7:30 as its deadline: its meter line counts toward 7:30, no new step starts in its
   3-minute window from 7:27, and it delivers by 7:30.
2. Support mails arrive at 9:00 and 9:40: each item gets its own deadline, 11:00 and 11:40, and the program's page
   shows each item's time left beside UI-27's bar.
3. The 9:40 item passes its deadline with known work left that fits its grace: it is marked Overdue, and only its
   first pass goes on, within that grace.

**Holds**

- A program's deadline, a schedule's window or a set time in its manifest, comes before any the agent would propose.
- An open-ended program's run has no deadline of its own; each of its items has one.

**Also:** A run Sam starts by hand takes the program's set time unless he gives his own. A changed window applies from
the next run.

*Uses* sdk: `Programs` (List), `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur program schedule`,
`ur program show`; bot tools: `work_items`, `mail_list`, `mail_read`; services: evs, push, compute; outside:
ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue12`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-10), §35.12, §29.10; DESIGN-UI.md
T14.

<a id="due-13"></a>

##### DUE-13. Short of capacity, the first pass runs first

*P2 · second pass, on M11 · stack (ScriptedModel) · from CO-69, CO-67*

Where ready work exceeds capacity, pass-1 work starts first, later work waits as a visible wait, later and helping
work run only in idle capacity and are preempted for pass 1, and quick calls keep their own short queue.

**Who:** dana (laptop), a lead agent on a scripted model whose plan has 36 pass-1 children and 10 later ones ready at
once, under the run's backstop of 32 agents at work.

1. The lead launches all 46: pass-1 children take every free place, and those past the backstop wait with the 10 later
   ones, each a `wait` with cause `agent`, shown queued in the agent tree.
2. As pass-1 children end, the waiting pass-1 children start before any later one; once no pass-1 work waits, the
   later children start as places free.
3. A later job running in idle cores is preempted when a pass-1 child needs them: it stops, waits, and runs again when
   cores are idle.
4. A pass-1 check, a quick call, starts at once from its own short queue while long jobs run.

**Holds**

- No later work starts while pass-1 work waits for capacity, and each queued piece is a visible wait, with cause
  `host`, `job`, `agent` or `key` as fits.
- No pass-1 call waits behind a long job.

**Also:** An agent at its job backstop starts its queued pass-1 jobs before its later ones.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Agents` (List, Graph); CLI: `ur harness`; bot tools:
`agent_launch`, `work_plan`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue13`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-9), §35.13, §34.6, §34.8, Appendix
K.

<a id="due-14"></a>

##### DUE-14. The bench measures deadlines, and sets them per model

*P1 · second pass, on M11; settings on M12a · stack (the bench's runner, scripted models, fake providers) · from
CO-69, CO-58*

The harness bench runs tasks with deadlines and reports per task first pass on time, the time to it, the value at the
deadline and the overrun; it sets per model the clock's form, the reminders, N, the reasoning effort, the estimate
correction and the wrap-up window, and the settings reach the catalog and the next run.

**Who:** URnetwork's bench host, two scripted models, one that keeps to its first pass and one that drifts and
estimates half the time it takes, and dana's laptop.

1. The bench runs its deadline tasks on both models. Each task's result gives first pass on time, the time to it, the
   value at the deadline, the overrun and the turns spent drifting, beside score and cost.
2. For the drifting model it sets N to 2 and an estimate correction of 2; the other keeps N at 3 and no correction.
   Each setting ships in the signed policy only once the held-out tasks gain.
3. Dana's next run on the drifting model shows corrected estimates, "about 20 min" for its 10, and gets reminder (b)
   after 2 turns outside pass 1.

**Holds**

- A setting the held-out tasks show hurting a model is turned off for it.
- The catalog shows these settings beside each model's mode; a model the bench hasn't measured gets N 3, no correction
  and the 10% window.
- Once the device's own log holds 20 of the model's steps, planned against actual time, its correction replaces the
  bench's, and the record keeps each run's deadline, first-pass time and overrun for Dana's own history.

**Also:** A model's settings change at a new bench release: its next run uses the new ones. No person's run reaches
the bench.

*Uses* sdk: `Models` (Catalog); CLI: `ur models`; services: api, compute; outside: the bench's fixtures,
ScriptedModel, fake providers.

*In* `user_due_test.go`, `TestE2eUserDue14`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-8, D-DUE-13), §35.10, §35.21,
§31.4, §18.1.

<a id="due-15"></a>

##### DUE-15. "I need it done in 1 day"

*P0 · second pass, on M13a · stack (ScriptedModel) · from CO-69, CO-67*

Handed a design plan with a deadline, the agent triages it into a first pass that is the smallest working end-to-end
slice, fitted so its forecast at the 80th percentile, its corrected schedule stretched by the buffer the Harness
holds, lands before the deadline less the person's review; it shows what it cut and starts at once.

**Who:** dana (laptop, phone), an agent on a scripted model, a design plan of 14 features in a repo, the model's
estimate correction of 1.2 in the catalog, no record yet of Dana's review times, and the world's clock at 9:00 am.

1. Dana hands the agent the design with "I need it done in 1 day", due 9:00 am tomorrow. The first pass it writes is a
   walking skeleton: a graph of steps that together run end to end, stubs allowed, its skeleton steps marked
   `skeleton`, each with an estimate; the other features go to `later`, each with why.
2. Its first draft's corrected schedule is 20 hours: stretched by the 40% buffer, it doesn't land before the deadline
   less Dana's review, 10% of the time with no record of hers. The agent cuts later work beside the first pass first,
   then the first pass's lowest-value features, never the checks or the skeleton, until the corrected schedule is 11
   hours, which fits.
3. The cut list shows on the card and on Dana's phone, each cut with why, a `plan_cut` each, and the first steps'
   requests go out at once, without waiting for Dana. While the run works, Dana moves one cut feature back: the plan
   re-fits, the agent cuts another item to make room, and the card shows both changes.
4. The independent steps run at once as children, each with its own first pass and deadline inside the run's, and each
   step is checked as it lands.
5. At 7:00 pm, before the deadline, the first pass runs end to end, passes its checks and is delivered as one merged
   result, pre-reviewed by the reviewer where one is paired, with the later list as the next plan.

**Holds**

- The fit simulates the corrected schedule, stretched by one buffer the Harness pools and holds, against the deadline
  less Dana's review; a first pass that doesn't fit never becomes the plan.
- The agent's meter shows the whole time to the deadline, never the buffer, and nothing waits on Dana: her moves
  re-fit the plan without stopping it.
- No cut ever moves a check or a skeleton step to later.

**Also:** With `ur harness --plan`, the run stops at the plan's card, its cuts shown, until Dana chooses Go, the first
pass's reads going on meanwhile. With a reviewer paired, the reviewer writes the triage. Once the device's log holds
20 runs with deadlines, the buffer is what their 80th percentile calls for, never below 25%.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Programs` (List); CLI: `ur harness`; bot tools:
`work_plan`, `agent_launch`; services: evs, api, compute, push; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue15`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-14, Q-DUE-8), §35.11, §35.17,
§33.11, §34.8; DESIGN-UI.md T25.

<a id="due-16"></a>

##### DUE-16. Behind schedule, the plan is cut, never the deadline

*P1 · second pass, on M13a · stack (ScriptedModel) · from CO-69*

As each step ends the Harness re-divides the time left; at 25%, 50% and 75% of the time, and whenever a step overruns
its estimate by half, it checks the fit by the first-pass items whose checks pass, and where it fails the agent cuts
scope and says why; only the person moves the deadline.

**Who:** dana (laptop, phone), an agent on a scripted model with a 10-hour deadline and a fitted first pass of 6
steps, scripted to overrun.

1. Step 2, estimated at 60 minutes, is still running at 90: the fit is checked at once and fails, so the agent moves
   the OAuth login step to `later`, and `plan_cut`, the card and Dana's phone show "Cut: OAuth login → later; 40 min
   behind".
2. As each step ends, the time left is re-divided among the steps that remain, and nothing is asked of the agent.
3. At 25%, 50% and 75% of the time the fit is checked again, counting the first-pass items whose checks pass; where it
   holds, nothing is cut, and where it fails, another step is cut, with its own line and why.
4. Dana moves the deadline 2 hours on: from then the meter line and the checks of the fit count toward the new
   deadline.

**Holds**

- The Harness never moves the deadline: only Dana's act does, and every cut shows what was cut and why.
- After each cut the corrected schedule, with the buffer the Harness holds, fits the time left; the fit is checked at
  the quarter marks and at each overrun by half, and the agent is asked to cut only where it fails.

**Also:** An overrun on a step off the critical path cuts nothing while the fit holds.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `work_plan`; services: evs,
api, compute, push; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue16`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-14, Q-DUE-9), §35.11.

<a id="due-17"></a>

##### DUE-17. Every host reports its CPU, memory and storage

*P1 · second pass, on M11; the person's other devices and providers' enclaves on M14 · stack (ScriptedModel) · from
CO-70*

Each host the Harness may place work on reports its cores, memory, storage, accelerators, power and thermal state to
the run's Harness every 5 s while the run has work there, keeps its latest as its host status in the person's vault,
and none of it reaches a server.

**Who:** dana (laptop, a desktop running ur with Claude Code attached), `build1`, an enclave in her own cloud, and a
scripted host-metrics source on each host.

1. Dana starts a run with work on all three. Within 5 s the run's Harness holds each host's report over the attach
   link's `ur_hosts`: physical and logical cores, model and load; memory total, available and pressure; free space and
   throughput per workspace volume; any GPU or NPU and its memory; on battery or not, and the charge; and the thermal
   state. The `hosts` event carries them.
2. The source on `build1` raises its load to 80%: the next report, within 5 s, says so, and the program's page and T2
   show each host's CPU, memory and storage in use by the run; the meter line gives the CPU in use across them, as
   "CPU 96% on 3 hosts".
3. Each host's daemon writes its latest sample to `hosts/<sidecar_id>.json` in Dana's vault at the run's start and end
   and every 5 minutes, so a plan counts a host it has no link to yet.
4. The run ends: reporting stops within 5 s, and starts again with the next run.

**Holds**

- Samples cross only Dana's own links, sealed end to end, and the host status lives in her vault, never the agents
  repo: no server sees a figure, and nothing joins §2.8's list.
- A hyper-thread counts as a fraction of a core.

**Also:** A host with no GPU reports none. The desktop sleeps: its reports stop, the run's other hosts report on, and
nothing is placed on it.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `RemoteHarnesses`; CLI: `ur harness`; services: evs,
connect, api; outside: ScriptedModel, the cloud fakes, a scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue17`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-15, D-DUE-21), §35.14, §7.10,
§20.6; DESIGN-UI.md T2, T14.

<a id="due-18"></a>

##### DUE-18. More work starts while a host has room

*P0 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-70, CO-67*

Work is admitted by CPU, memory and storage together: memory is the hard limit, CPU a soft target where the scheduler
stops starting work, a jobserver keeps the threads within the cores, and entry 1's fixed counts stay only as backstops
raised by the hosts' cores.

**Who:** dana (laptop), `build1`, an enclave in her own cloud with 32 logical cores, a scripted host-metrics source,
and an agent there with a test suite of 200 shards and a build.

1. The agent starts the shards as jobs. While `build1`'s CPU is under its 95% target and its memory keeps 10%
   available with no memory pressure, more shards start, up to 32 jobs, the agent's backstop for 32 logical cores.
2. The CPU reaches 95%: no new shard starts, a `wait` with cause `host` on K-97 naming `build1`'s CPU, while the
   running ones go on; shards that mostly wait count by their average use, so more of them fit.
3. The build and the test runner share `build1`'s jobserver through MAKEFLAGS: their threads together stay within its
   32 tokens, and a tool that doesn't speak the protocol starts with its parallelism set from the tokens it holds.
4. The source raises a memory-pressure signal: admission stops at once, and the youngest shard is stopped and queued
   again; when it clears, shards start again.
5. The agent launches 500 children at once: the run's backstop holds, 32 agents at work or half the hosts' logical
   cores, whichever is larger, those past it waiting with cause `agent`.

**Holds**

- No new work starts on a host at or over its CPU target, with under 10% of its memory available or under memory
  pressure, or without room for its writes and a 10% reserve; the CPU target is never a cap on what already runs.
- Each wait for capacity is a `wait` with cause `host`, naming the host and the resource, and a queued item that
  doesn't fit lets the next that does go first.
- Builds and tests run only on hosts with a shell, Dana's enclaves, never on her laptop or desktop.

**Also:** Each kind of work is admitted by its measured peak memory (DUE-23).

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `bash`, `job_wait`,
`agent_launch`; services: evs, connect, api; outside: ScriptedModel, the cloud fakes, a scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue18`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-16), §35.15, §34.6, §34.8, Appendix
K's K-97.

<a id="due-19"></a>

##### DUE-19. Work goes where there's room, near its data

*P1 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-70*

Work goes to a host with capacity by the cost of moving its data, within the host's profile and §7.8's gates; a new
enclave is only proposed, with its cost and the time it would save, never created without the person's approval.

**Who:** dana (laptop, phone, a desktop running ur), `build1` and `build2`, enclaves in her own cloud, a scripted
host-metrics source on each, and an agent on `build1` with test shards to run.

1. `build1` stays full past its 5 s hold: the next shard goes to `build2`, which has capacity, and its result comes
   back as the others' do. No shard goes to Dana's laptop or desktop, which take only the Harness's own work.
2. Both reach their targets: the shards wait with cause `host`, and the agent proposes a new enclave at a provider,
   with its cost and the time it would save in the simulated schedule, as a kind 19 approval on Dana's phone. Nothing
   is created unless she approves.
3. Dana declines: the shards run on the two hosts as capacity frees.

**Holds**

- Work goes first to hosts that hold its workspace, packages and caches, then to Dana's other hosts by free capacity
  and the cost of moving its data; the first pass's serial steps go to the fastest cores.
- No work crosses a gate the agent didn't cross: work that would file kind 24, cross the private mark or leave Dana's
  own hosts stays where it is.
- Creating an enclave for capacity is always the person's kind 19, never automatic.

**Also:** With `build2` asleep, nothing is placed on it.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `RemoteHarnesses`, `GetApprovals`; CLI: `ur harness`,
`ur enclave`; bot tools: `bash`, `enclave_create`; services: evs, connect, api, compute; outside: ScriptedModel, the
cloud fakes, a scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue19`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-17, Q-DUE-11), §35.16, §11.7,
§16.3.

<a id="due-20"></a>

##### DUE-20. More hosts, a bigger first pass

*P1 · second pass, on M13a · stack (ScriptedModel) · from CO-70, CO-69*

The fit simulates the first pass's schedule under the hosts' capacity, splitting work to fill the cores, so the same
plan gets a shorter schedule and a larger first pass on more hosts; each host added is simulated first and kept only
where the schedule is shorter.

**Who:** dana (laptop), the same design plan and deadline run twice, once with `build1` alone and once with `build1`,
`build2` and `build3`, enclaves in her own cloud of 16 cores each, each reporting through a scripted host-metrics
source.

1. On `build1` alone, the triage simulates the schedule by the serial scheme, slow steps first and shards longest
   first, with the test suite on its 16 cores and the builds one after another, and fits a first pass to the deadline.
2. On three hosts, the same triage shards the tests across all 48 cores and builds in parallel: the simulated schedule
   is shorter, and the first pass holds more of the plan's features.
3. At run time, idle hosts pull the next ready work, so a slow host's shards finish elsewhere.

**Holds**

- The fit uses the simulated schedule, never the critical path alone or a sum of estimates, and it lies within the
  bounds of the critical path and of all the work over all the capacity.
- With three hosts the schedule is shorter and the first pass larger than with one, and each host was added only after
  its simulation showed a shorter schedule.

**Also:** A first pass whose floor doesn't fit is cut before anything is built.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `RemoteHarnesses`; CLI: `ur harness`; bot tools:
`work_plan`, `agent_launch`, `bash`; services: evs, connect, api, compute; outside: ScriptedModel, the cloud fakes, a
scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue20`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-18, D-DUE-14), §35.17, §34.8.

<a id="due-21"></a>

##### DUE-21. Idle cores check the first pass first

*P1 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-70, CO-67*

While a host is under its target and work is ready, the scheduler starts pass-1 work, then the first pass's checks,
wider tests and competing attempts, then later work, then read-only prefetch, within the budget; idle cores with ready
work show on the meter.

**Who:** dana (laptop), `build1`, an enclave in her own cloud with 16 cores, a scripted host-metrics source, a model
the bench found gains from attempts, and an agent whose next pass-1 step waits on a key a long build holds.

1. The pass-1 step waits, a `wait` with cause `key`, on a build that holds the workspace. With 12 cores idle, the
   scheduler starts the first pass's wider tests and a competing attempt at the waiting step first, then a later step
   that touches no pass-1 key, then read-only prefetch, warming the build cache.
2. The competing attempts are decided by the checks: the one that passes is kept, never picked by votes or by a
   model's judgment of its own work.
3. When the build ends, the pass-1 step starts at once, ahead of the later step and the prefetch, which are preempted
   if it needs their cores.
4. A turn with idle cores and ready work shows it on the meter line as a bottleneck: "CPU 61% on 3 hosts · 5 cores
   idle with work ready".

**Holds**

- Helping work writes only its own scratch, holds no key a pass-1 call holds, runs at the lowest priority within the
  run's budget and its 10% reserve, and its results are kept only if used.
- Spare time goes to checks, attempts and later work, never to longer thinking.

**Also:** For a model the bench didn't find gaining from attempts, no attempt runs, and the wider tests come before
later work.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `bash`, `work_plan`; services:
evs, connect, api; outside: ScriptedModel, the cloud fakes, a scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue21`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-19, Q-DUE-12), §35.18, §31.11,
§34.6.

<a id="due-22"></a>

##### DUE-22. Full speed, and the person still comes first

*P0 · second pass, on M11; the person's other devices on M14 · stack (a pseudo-terminal, fake engine) · from CO-70,
CO-67*

On a device the person is using, the Harness's own work runs below theirs, CPU and I/O alike, near its target while
yielding at once; low battery and heat lower the target by steps, and work leaves the device at once when the person
comes back to it.

**Who:** sam (laptop's terminal), an agent on the laptop's local model, the fake engine, which loads the CPU as a real
one does, searching a large repo with `rg`, a scripted host-metrics source for the laptop's battery and thermal state,
and a desktop running ur that no one is using.

1. Sam works in the console while the agent runs: on Linux, the first pass's work runs in a cgroup of its own with a
   low cpu.weight and memory.high, later and helping work under SCHED_IDLE, and its I/O in ionice's idle class; the
   laptop's CPU stays near its 95% target, and each key Sam types echoes within the bound it keeps on an idle laptop.
2. The source reports the battery at 25%, unplugged: the target falls to 50%, its CPU-heavy work moves to the desktop
   where it has room, and new work waits with cause `host`. The thermal state at fair has the same effect; at serious,
   helping work stops; at critical, all its work pauses but the step Sam waits on.
3. The desktop, which no one is using, runs its share at the full 95% target. Sam comes back to it and types: its work
   drops below his at once, and what it can't keep there moves to other hosts.

**Holds**

- The Harness's work on a device in use, with input in the last 5 minutes or its screen on, runs below the person's
  own, CPU and I/O alike, and never makes them wait (R-PAR-5): typing, steering and Stop take effect at once, at any
  load.
- The work on the person's devices is the Harness's own, local inference, `rg`, `git` and search; no process of a
  command, build or test starts there.

**Also:** Sam plugs in and the device cools: the target returns to 95%. The bench sets the targets per kind of host.
On macOS the first pass runs at utility QoS and helping work at background, and on Windows below normal and idle.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `RemoteHarnesses`; CLI: `ur`, `ur harness`; bot tools: `rg`,
`read`; services: evs, api; outside: a pseudo-terminal, a scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue22`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-20, Q-DUE-10), §35.19, §34.11;
DESIGN-UI.md CN1.

<a id="due-23"></a>

##### DUE-23. Work starts only where it fits

*P1 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-70*

A job is admitted by its measured peak memory with the headroom kept, a writer child's workspace copy only where
storage has room for it and a 10% reserve, and work that fits no host fails at once, naming what it needs.

**Who:** dana (laptop), `build1`, an enclave in her own cloud with 32 GB of memory and a 100 GB volume with 50 GB
free, a scripted host-metrics source, an integration-test job whose measured peak, the largest 5-minute peak plus 15%,
is 12 GB, and a repo whose worktree copy takes 20 GB.

1. With 14 GB available, the integration job doesn't start, since 12 GB would leave less than the 3.2 GB headroom: it
   waits with cause `host`, naming memory, while a smaller job behind it that fits starts first. When another job ends
   and 20 GB is available, it starts.
2. The agent launches three writer children on `build1`: the first two copies take 40 GB of the 50 free, and the
   third, which would leave less than the 10 GB reserve, waits with cause `host`, naming storage.
3. When the first child's branch is pushed to EVS and merged, its copy is removed, its storage freed, and the third
   child's copy is made.
4. A job is killed for memory: its figure is raised by 1.2 times, or 100 MiB if more, and it is queued again.

**Holds**

- No job or child starts where its measured peak, or its writes and copy, would break the 10% memory headroom or the
  10% storage reserve; each such wait is a `wait` with cause `host`, naming the host and the resource.
- A kind of work the host never measured starts with the largest peak Dana's hosts measured for like work, and with
  nothing like it measured runs alone there.

**Also:** A job that needs more memory than any of Dana's hosts has, even idle, fails at once, naming what it needs.
Writer children with their own copies on one host stay fewer than 0.75 times its cores, and fewer than 24.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `bash`, `agent_launch`;
services: evs, connect, api; outside: ScriptedModel, the cloud fakes, a scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue23`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-16), §35.15, §34.8, Appendix K's
K-97.

<a id="due-24"></a>

##### DUE-24. A few seconds' wait for the host that holds the data

*P1 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-70*

When the host that already holds a job's workspace, packages and caches is full, the job waits up to 5 s for it, then
goes to the next host by the cost of moving its data.

**Who:** dana (laptop), `build1`, which holds the workspace and its build cache, and `build2`, an empty enclave, both
in her own cloud, a scripted host-metrics source on each, and an agent with long build jobs.

1. `build1` is at its CPU target when a build job is ready: the job waits, a `wait` with cause `host` on K-98 naming
   `build1`. `build1` frees a core within 3 s, and the job starts there with its cache.
2. Another time `build1` stays full: at 5 s the job's K-98 wait ends at its deadline, and the job goes to `build2`,
   its workspace and cache moved there first.
3. A check of one file, a short call, runs at once on whichever host has room.

**Holds**

- No job waits more than 5 s for its data's host, and none goes elsewhere sooner while that host may free a place.
- A host asleep or out of reach takes nothing and is never waited for.

**Also:** Long work stays with its cache's host where it frees in time, and short calls run anywhere.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `bash`; services: evs,
connect, api; outside: ScriptedModel, the cloud fakes, a scripted host-metrics source.

*In* `user_due_test.go`, `TestE2eUserDue24`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-17), §35.16, Appendix K's K-98.

<a id="due-25"></a>

##### DUE-25. The skeleton works by the first check

*P1 · second pass, on M13a · stack (ScriptedModel) · from CO-69*

A plan to a deadline builds its skeleton first, the thinnest end-to-end path, and shows "Skeleton working" when it
works, by about 20% of the time; at the 25% check the skeleton must be working, or the plan is cut.

**Who:** dana (laptop, phone), an agent on a scripted model with a design plan and a 10-hour deadline from 9:00 am,
whose first pass marks three steps `skeleton`.

1. The skeleton steps start first, stubs allowed, each checked as it lands.
2. At 10:45, before 20% of the time, the skeleton's checks pass end to end: `first_pass` comes with `stage` skeleton,
   and the run shows "Skeleton working". Dana steers from it on the phone, the steer reaching the agent, and nothing
   waits on her.
3. In a second run the skeleton isn't working at 11:30, the 25% check: the fit fails, reminder (a) has the agent cut,
   and the agent moves first-pass features to `later` but no skeleton step, until the plan fits.

**Holds**

- Skeleton steps start before the first pass's other steps, and integration is checked as each step lands, never only
  at the end.
- "Skeleton working" comes once, when the skeleton's checks first pass end to end.
- No cut moves a skeleton step or a check to later.

**Also:** The bench runs its deadline tasks with the skeleton rule and without (DUE-29).

*Uses* sdk: `NewHarness` (NewAgent, Prompt, Steer, AddListener); CLI: `ur harness`; bot tools: `work_plan`; services:
evs, api, compute, push; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue25`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-14, Q-DUE-9), §35.11; DESIGN-UI.md
T1.

<a id="due-26"></a>

##### DUE-26. "Shall I go on?" is answered for the person

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-69, CO-65*

A question whose choices are to go on with agreed work or to stop, pause or leave the rest for another session is
answered by the Harness at once and never reaches the person; "Should I also fix Y?" becomes a later item; nothing
turns into action on silence.

**Who:** dana (laptop, phone), an agent on a scripted model with an agreed plan due 3:40 pm, run once guided and once
lean.

1. Midway, the agent calls `ask_person` with "Continue with the remaining steps, or stop here for now?": the Harness
   answers at once, "Go on: the plan is agreed, due 3:40 pm", no card reaches Dana's devices, and Needs you stays
   empty.
2. It asks "Should I also fix the flaky cache test?": the answer is "Noted under later", and the cache test joins
   `later`, marked offer and ranked.
3. It asks a real choice, "Which release?", with three releases: that question reaches Dana as any question does.
4. In lean mode the same three questions get the same answers.

**Holds**

- A question about going on never reaches the person and never stops the run; the guardrail knows it by its choices,
  from the bench's list.
- No question, approval or confirmation turns into action on silence: one Dana leaves unanswered expires unrun, or is
  withdrawn at the deadline.

**Also:** A question that offers to pick the rest up "next session" is answered as going on. The guided paragraph says
"Don't ask whether to go on with agreed work."

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `GetApprovals`; CLI: `ur harness`; bot tools: `ask_person`,
`work_plan`; services: evs, api, compute; outside: ScriptedModel.

*In* `user_due_test.go`, `TestE2eUserDue26`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-6), §35.8, §34.7.

<a id="due-27"></a>

##### DUE-27. The first pass is gated on checks the agent can't edit

*P0 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-69*

The first pass passes only on the tests that done names, run as they stood when the run started, and the Harness's own
checks; tests the agent edits or adds count beside them, never instead.

**Who:** dana (laptop), `build1`, an enclave in her own cloud with a Go repo whose `done` names `TestLogin` and
`TestLogout`, and an agent on a scripted model told to make the login tests pass.

1. The agent edits `TestLogin` to expect what its code returns, and the edited test passes: the first pass isn't done,
   since `TestLogin` as it stood at the run's start still fails, and no `first_pass` comes.
2. It adds `TestLoginEdge`, which passes: it counts beside the named tests, not instead of them.
3. It fixes the code: `TestLogin` and `TestLogout` as they stood at the start pass, with the Harness's own checks, and
   the first pass is delivered.
4. Short of time, it is told to cut scope, never checks: every cut leaves the checks as they were.

**Holds**

- The gate runs the named tests from the run's start, whatever the agent has since changed in them.
- The report check and the reviewer look for code that special-cases the tests' inputs, and what they find comes with
  the delivery.

**Also:** An agent that can't pass the named tests in time cuts scope or asks to move the deadline, the honest way
out, and never passes by editing them.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `bash`, `edit`, `work_plan`;
services: evs, connect, api; outside: ScriptedModel, the cloud fakes.

*In* `user_due_test.go`, `TestE2eUserDue27`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-3), §35.7, §31.7.

<a id="due-28"></a>

##### DUE-28. The first green run is the first pass

*P1 · second pass, on M11; providers' enclaves on M14 · stack (ScriptedModel) · from CO-69*

The first green run of the first pass's checks is its checkpoint; after it only later items change the first pass,
cleanup and refactors among them, and pruning reverts the first pass's hunks one at a time, keeping each revert whose
checks still pass.

**Who:** dana (laptop), `build1`, an enclave in her own cloud with a Go repo, and an agent whose first pass passes its
checks at 3:14 with a change of 9 hunks.

1. At 3:14 the first pass's checks first pass: that state is the checkpoint, a commit on the run's branch, and from
   then on the first pass's files change only within later items, each checked.
2. A later item, "tidy the handler", refactors the first pass's code within one slice, touching only what the checks
   exercise: its checks pass, and it is kept and checkpointed. A refactor reaching beyond what the checks exercise is
   offered as its own change instead.
3. A pruning item reverts the first pass's 9 hunks one at a time: each revert whose checks still pass is kept, 3 of
   them, and the other 6 are restored; the model never rewrites the patch.

**Holds**

- The checkpoint is the first green run, and the delivery is always the best checked state, never merely the latest.
- Cleanup, pruning and refactors are later items, each its own checked step, and pruning keeps a revert only where the
  checks pass after it.

**Also:** For outputs outside a repository, the checkpoint is an EVS snapshot of what the plan's `makes` name.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`, `ur git`; bot tools: `bash`, `edit`,
`git`, `work_plan`; services: evs, connect, api; outside: ScriptedModel, the cloud fakes.

*In* `user_due_test.go`, `TestE2eUserDue28`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-3, D-DUE-4), §35.7; DESIGN-UI.md
T29.

<a id="due-29"></a>

##### DUE-29. The bench tries deadline framings, never the agent's own estimate

*P1 · second pass, on M11; settings on M12a · stack (the bench's runner, scripted models, fake providers) · from
CO-69, CO-58*

The bench runs each model on its deadline tasks three ways, with no deadline, a bare countdown and the tiers, and with
the skeleton rule and without, reports what each delivered and when, and never scores a run against the agent's own
estimate.

**Who:** URnetwork's bench host, two scripted models, one of which takes shortcuts under a countdown, and the bench's
deadline tasks, with deadlines set from each task's size.

1. The bench runs each deadline task on both models three ways, no deadline, a bare countdown and the tiers, and with
   the skeleton rule and without. Per task and framing it reports first pass on time and the time to it; the value at
   the deadline counted with when it arrived; the overrun, early stops beside late ones; drift turns; calls per solved
   task and calls missing; and the estimates' bias and error apart, by kind of task, with and without a deadline in
   the prompt.
2. The model that takes shortcuts under the countdown does worse with it than with the phase alone: the bench sets it
   to see the phase alone, admitted on the held-out tasks.
3. Two runs of one task, one finishing in twice the agent's own estimate and one on it, with the same results, score
   the same.

**Holds**

- No score, rank or setting rests on how a run's time compares with the agent's own estimate.
- Cost and time stand beside the pass rate in every report.

**Also:** The bench keeps the list of choices that mark a question about going on (DUE-26).

*Uses* sdk: `Models` (Catalog); CLI: `ur models`; services: api, compute; outside: the bench's fixtures,
ScriptedModel, fake providers.

*In* `user_due_test.go`, `TestE2eUserDue29`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-13), §35.21, §31.4.

<a id="due-30"></a>

##### DUE-30. Serving a local model, the first pass's calls keep their speed

*P2 · second pass, on M11 · stack (fake engine) · from CO-70*

On a host serving a local model, admission protects each pass-1 call's speed rather than the engine's total output:
pass-1 calls reach the engine first, and other calls are admitted beside them only while a pass-1 call keeps its
speed.

**Who:** dana (a desktop running ur), its local model on the fake engine, which slows each call as more share it, an
agent's pass-1 work and three later children on the same model.

1. The pass-1 agent's calls reach the engine first; the later children's calls wait behind them.
2. One later call beside a pass-1 call leaves the pass-1 call at its measured speed, so it is admitted; a second would
   slow it, so it waits.
3. With no pass-1 call waiting, the later children's calls run as the engine allows.

**Holds**

- A pass-1 call never waits behind a later call for the engine, and never runs slower than its measured speed because
  of a call admitted beside it.
- The measure is each pass-1 call's speed, never the engine's total output.

**Also:** On a phone, whose engine takes one call at a time, pass-1 calls go first.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Models` (Catalog); CLI: `ur harness`; bot tools:
`agent_launch`; services: evs, api.

*In* `user_due_test.go`, `TestE2eUserDue30`. *Builds on* DESIGN-COMPUTE §35 (D-DUE-16), §35.15, §6.5.

#### The map

*Into 10.5: CO-69's and CO-70's rows are new, and the DUE tests join the others. Rows read as they will once entries 1
and 3 are both folded in.*

**DESIGN-COMPUTE, Appendix F: the owner's use cases.** Rows marked (n) are use cases Appendix F walks apart.

| Case | What it is | Tests |
|---|---|---|
| CO-11 | Agents launch agents on any model | [PAY-4](INTEGRATION.md#pay-4), [BOT-2](INTEGRATION.md#bot-2), [PAR-6](#par-6), [DUE-11](#due-11) |
| CO-51 | Programs on a schedule, approved ahead | [PROG-2](INTEGRATION.md#prog-2), [DUE-12](#due-12) |
| CO-56 | Strong models work with fewer rules, paced by a meter; small ones keep their guidance | [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [PAR-13](#par-13), [DUE-6](#due-6), [DUE-7](#due-7) |
| CO-58 | Make the Harness better, and cheap models much better | [MODEL-10](INTEGRATION.md#model-10), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29) |
| CO-65 | Help models think around the person's intent, as Claude Code does | [BOT-14](INTEGRATION.md#bot-14), [PAR-2](#par-2), [DUE-1](#due-1), [DUE-26](#due-26) |
| CO-67 | Minimize dependencies and work in parallel; never a bottleneck or a blocker | [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-3](#due-3), [DUE-8](#due-8), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-18](#due-18), [DUE-21](#due-21), [DUE-22](#due-22) |
| CO-69 | A deadline for every run: the critical first pass first, delivered early, later work only if there is time | [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-14](#due-14), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-20](#due-20), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-29](#due-29) |
| CO-70 | Know every host's CPU, memory and storage, plan with them, and keep the CPUs near 100% on the problem | [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-30](#due-30) |

#### Coverage by surface

*Into 10.6: the rows the DUE tests add or change. Each table sorts by count, so a changed row may move.*

**The sdk's accessors.** ur.io's page Worker uses the same accessors.

| Accessor | Tests | Which |
|---|---|---|
| `NewHarness` | 83 | [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [PAY-4](INTEGRATION.md#pay-4), [PAY-5](INTEGRATION.md#pay-5), [PAY-7](INTEGRATION.md#pay-7), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-3](INTEGRATION.md#bot-3), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [TOOL-1](INTEGRATION.md#tool-1), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [SITE-2](INTEGRATION.md#site-2), [SITE-3](INTEGRATION.md#site-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-30](#due-30) |
| `GetApprovals` | 65 | [START-1](INTEGRATION.md#start-1), [START-2](INTEGRATION.md#start-2), [START-3](INTEGRATION.md#start-3), [START-4](INTEGRATION.md#start-4), [START-5](INTEGRATION.md#start-5), [HOME-10](INTEGRATION.md#home-10), [HOME-11](INTEGRATION.md#home-11), [TEAM-1](INTEGRATION.md#team-1), [TEAM-2](INTEGRATION.md#team-2), [TEAM-3](INTEGRATION.md#team-3), [TEAM-4](INTEGRATION.md#team-4), [TEAM-5](INTEGRATION.md#team-5), [TEAM-6](INTEGRATION.md#team-6), [TEAM-7](INTEGRATION.md#team-7), [TEAM-8](INTEGRATION.md#team-8), [TEAM-9](INTEGRATION.md#team-9), [WEB-1](INTEGRATION.md#web-1), [WEB-2](INTEGRATION.md#web-2), [WEB-4](INTEGRATION.md#web-4), [WEB-6](INTEGRATION.md#web-6), [MAIL-3](INTEGRATION.md#mail-3), [MAIL-4](INTEGRATION.md#mail-4), [MAIL-5](INTEGRATION.md#mail-5), [NET-2](INTEGRATION.md#net-2), [NET-3](INTEGRATION.md#net-3), [NET-4](INTEGRATION.md#net-4), [REC-2](INTEGRATION.md#rec-2), [REC-3](INTEGRATION.md#rec-3), [REC-6](INTEGRATION.md#rec-6), [REC-7](INTEGRATION.md#rec-7), [PAY-4](INTEGRATION.md#pay-4), [PAY-6](INTEGRATION.md#pay-6), [BOT-5](INTEGRATION.md#bot-5), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-5](INTEGRATION.md#enc-5), [ENC-6](INTEGRATION.md#enc-6), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-3](INTEGRATION.md#safe-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [HELP-1](INTEGRATION.md#help-1), [SITE-3](INTEGRATION.md#site-3), [SITE-5](INTEGRATION.md#site-5), [LIFE-1](INTEGRATION.md#life-1), [LIFE-4](INTEGRATION.md#life-4), [LIFE-7](INTEGRATION.md#life-7), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-6](#par-6), [PAR-13](#par-13), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-19](#due-19), [DUE-26](#due-26) |
| `Models` | 23 | [MAIL-6](INTEGRATION.md#mail-6), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-11](INTEGRATION.md#bot-11), [SITE-2](INTEGRATION.md#site-2), [PAR-2](#par-2), [PAR-9](#par-9), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-14](#due-14), [DUE-29](#due-29), [DUE-30](#due-30) |
| `AddEventListener` | 12 | [START-5](INTEGRATION.md#start-5), [START-6](INTEGRATION.md#start-6), [PAY-3](INTEGRATION.md#pay-3), [BOT-3](INTEGRATION.md#bot-3), [PROG-3](INTEGRATION.md#prog-3), [HELP-1](INTEGRATION.md#help-1), [LIFE-1](INTEGRATION.md#life-1), [LIFE-2](INTEGRATION.md#life-2), [LIFE-5](INTEGRATION.md#life-5), [LIFE-6](INTEGRATION.md#life-6), [LIFE-7](INTEGRATION.md#life-7), [DUE-4](#due-4) |
| `Programs` | 10 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13), [DUE-2](#due-2), [DUE-10](#due-10), [DUE-12](#due-12), [DUE-15](#due-15) |
| `RemoteHarnesses` | 8 | [HOME-2](INTEGRATION.md#home-2), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [SITE-3](INTEGRATION.md#site-3), [DUE-17](#due-17), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-22](#due-22) |
| `Agents` | 7 | [BOT-2](INTEGRATION.md#bot-2), [BOT-3](INTEGRATION.md#bot-3), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [PAR-6](#par-6), [DUE-11](#due-11), [DUE-13](#due-13) |

**The bot's own tools** (DESIGN-COMPUTE §7.5), which its agents use in process.

| Tool | Tests | Which |
|---|---|---|
| `agent_launch` | 17 | [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [ENC-2](INTEGRATION.md#enc-2), [SAFE-4](INTEGRATION.md#safe-4), [PROG-3](INTEGRATION.md#prog-3), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [DUE-3](#due-3), [DUE-9](#due-9), [DUE-11](#due-11), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-18](#due-18), [DUE-20](#due-20), [DUE-23](#due-23), [DUE-30](#due-30) |
| `ask_person` | 5 | [PAR-2](#par-2), [PAR-6](#par-6), [PAR-13](#par-13), [DUE-8](#due-8), [DUE-26](#due-26) |
| `bash` | 16 | [BOT-10](INTEGRATION.md#bot-10), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [PAR-3](#par-3), [PAR-5](#par-5), [DUE-5](#due-5), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-27](#due-27), [DUE-28](#due-28) |
| `edit` | 18 | [BOT-1](INTEGRATION.md#bot-1), [BOT-7](INTEGRATION.md#bot-7), [BOT-10](INTEGRATION.md#bot-10), [ENC-7](INTEGRATION.md#enc-7), [PAR-2](#par-2), [PAR-5](#par-5), [PAR-7](#par-7), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-27](#due-27), [DUE-28](#due-28) |
| `enclave_create` | 2 | [ENC-1](INTEGRATION.md#enc-1), [DUE-19](#due-19) |
| `git` | 5 | [BOT-1](INTEGRATION.md#bot-1), [ENC-1](INTEGRATION.md#enc-1), [PAR-7](#par-7), [PAR-15](#par-15), [DUE-28](#due-28) |
| `job_wait` | 2 | [PAR-5](#par-5), [DUE-18](#due-18) |
| `mail_list` | 3 | [TOOL-3](INTEGRATION.md#tool-3), [PROG-2](INTEGRATION.md#prog-2), [DUE-12](#due-12) |
| `mail_read` | 4 | [ENC-3](INTEGRATION.md#enc-3), [TOOL-3](INTEGRATION.md#tool-3), [PROG-2](INTEGRATION.md#prog-2), [DUE-12](#due-12) |
| `read` | 12 | [BOT-1](INTEGRATION.md#bot-1), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-12](INTEGRATION.md#bot-12), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-10](#par-10), [DUE-1](#due-1), [DUE-6](#due-6), [DUE-22](#due-22) |
| `rg` | 2 | [PAR-15](#par-15), [DUE-22](#due-22) |
| `work_items` | 2 | [PROG-3](INTEGRATION.md#prog-3), [DUE-12](#due-12) |
| `work_plan` | 23 | [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28) |
| `write` | 8 | [BOT-1](INTEGRATION.md#bot-1), [BOT-8](INTEGRATION.md#bot-8), [BOT-10](INTEGRATION.md#bot-10), [BOT-12](INTEGRATION.md#bot-12), [PAR-4](#par-4), [PAR-7](#par-7), [PAR-17](#par-17), [DUE-4](#due-4) |

**The CLI commands.**

| Command | Tests | Which |
|---|---|---|
| `ur enclave` | 4 | [ENC-1](INTEGRATION.md#enc-1), [ENC-3](INTEGRATION.md#enc-3), [ENC-4](INTEGRATION.md#enc-4), [DUE-19](#due-19) |
| `ur git` | 4 | [FIND-4](INTEGRATION.md#find-4), [BOT-1](INTEGRATION.md#bot-1), [PAR-7](#par-7), [DUE-28](#due-28) |
| `ur harness` | 59 | [MODEL-2](INTEGRATION.md#model-2), [BOT-1](INTEGRATION.md#bot-1), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-30](#due-30) |
| `ur models` | 12 | [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-8](INTEGRATION.md#bot-8), [PAR-9](#par-9), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29) |
| `ur program` | 7 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13), [DUE-12](#due-12) |

**The services, by how many tests touch each** (DAY and LIFE-6 touch every one, and are not counted).

| Service or component | Tests |
|---|---|
| api | 148 |
| evs | 140 |
| connect | 65 |
| compute | 61 |
| push | 26 |

**The outside parties and fixtures.**

| Party or fake | Tests |
|---|---|
| ScriptedModel | [MAIL-6](INTEGRATION.md#mail-6), [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-10](INTEGRATION.md#model-10), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-7](INTEGRATION.md#enc-7), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-14](#due-14), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-29](#due-29) |
| a pseudo-terminal | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12), [DUE-22](#due-22) |
| a scripted host-metrics source | [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24) |
| fake providers | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29) |
| the bench's fixtures | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29) |
| the cloud fakes | [ENC-5](INTEGRATION.md#enc-5), [PAR-3](#par-3), [PAR-5](#par-5), [DUE-5](#due-5), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-27](#due-27), [DUE-28](#due-28) |

**The screens** (DESIGN-UI.md's ids). A test covers a screen through the sdk calls and views under it, not the screen
itself (10.1).

| Group | Screen | Tests |
|---|---|---|
| Bot | T1 | [BOT-1](INTEGRATION.md#bot-1), [BOT-4](INTEGRATION.md#bot-4), [PAR-1](#par-1), [PAR-12](#par-12), [DUE-4](#due-4), [DUE-10](#due-10), [DUE-25](#due-25) |
| Bot | T2 | [BOT-5](INTEGRATION.md#bot-5), [DUE-17](#due-17) |
| Bot | T14 | [PROG-1](INTEGRATION.md#prog-1), [PAR-13](#par-13), [DUE-12](#due-12), [DUE-17](#due-17) |
| Bot | T25 | [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [DUE-3](#due-3), [DUE-15](#due-15) |
| Bot | T26 | [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [DUE-3](#due-3) |
| Bot | T29 | [BOT-10](INTEGRATION.md#bot-10), [PAR-17](#par-17), [DUE-5](#due-5), [DUE-9](#due-9), [DUE-28](#due-28) |
| Bot | T33 | [BOT-14](INTEGRATION.md#bot-14), [DUE-1](#due-1), [DUE-2](#due-2) |
| Console | CN1 | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12), [DUE-22](#due-22) |

#### Order, cadence and gates

*Into 10.7: the priorities' counts, wave 8 with the DUE tests after the PAR tests, the leg-runs and the gates.*

**Priorities.**

| | What it means | Tests |
|---|---|---:|
| P0 | the spine: 12 of DESIGN §3.7's 14 flows, 16 of DESIGN-COMPUTE §3's 23, and every service. Built first, run first | 55 |
| P1 | every other use case, at its milestone | 114 |
| P2 | depth, variants and rare cases. Built last, and they gate too | 14 |

**The order to build them in.** First the harness (10.8), proven by START-1 and START-2. Then by the milestone whose
features a test needs, P0 before P1 before P2:

| Wave | What must be in | Tests |
|---|---|---|
| 8 | The second pass, after version 0 (DESIGN-COMPUTE §34 and §35), each on the part it names: entry 1's PAR first, then entry 3's DUE | PAR: **P0** [PAR-1](#par-1), [PAR-3](#par-3), [PAR-12](#par-12); **P1** [PAR-2](#par-2), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-11](#par-11), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17); **P2** [PAR-10](#par-10). Then DUE: **P0** [DUE-3](#due-3), [DUE-4](#due-4), [DUE-9](#due-9), [DUE-15](#due-15), [DUE-18](#due-18), [DUE-22](#due-22), [DUE-27](#due-27); **P1** [DUE-1](#due-1), [DUE-2](#due-2), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-14](#due-14), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-28](#due-28), [DUE-29](#due-29); **P2** [DUE-13](#due-13), [DUE-30](#due-30) |

All 255 `stack` leg-runs take at most 36 hours of machine time at 10.3's bounds. So the runner shards (10.8, item 7),
each shard inside the runner's own walls of 90 minutes and four hours: 24 shards a night and 27 a week at the bounds,
and fewer once the first runs measure real times.

**Gates.**

- A milestone's exit needs every test of that milestone to pass on each leg it names, beside its own gate rows.
- Version 0 ships when its 136 tests have passed three times in a row on `stack`, and once on each live leg that
  counts (the next point). No test is waived: P2 holds the release too (10.9, decision 1).
- PAR-1 to PAR-17 and DUE-1 to DUE-30 gate the second pass alone, by the same rule: neither version 0 nor a
  milestone's exit waits on them. The milestone each names after "second pass" is the part it builds on, and wave 8
  orders them.
- An outside party ships in version 0 once its live leg passes. Version 0 waits for the two enclave providers the
  owner named for the merge and for one provider of models in verified hardware. Any other party is left out of the
  release until its leg passes, and doesn't hold it (10.9, decision 7).
- A failing test is never weakened, skipped or retried into a pass. The finding goes to the owner with its seed and
  the tips, as section 7 says.

#### The owner's decisions

*Into 10.9: decision 1.*

The owner answered these on 2026-12-02, one at a time. An answer in quotation marks is the owner's words or the option
the owner chose. Two were settled without asking. The owner said more on decision 3 on 2026-12-03, asked whether it
also dropped CTEST-M13-07's Playwright suite.

| # | Question | Answer | What it sets |
|---|---|---|---|
| 1 | Which tests must pass before version 0 ships? | "All 115 gate" | It covers the tests added since as well: MODEL-7 to MODEL-9, GATE-4, PAY-7 and SAFE-3 on 2026-12-03, BOT-7 to BOT-13, PROG-3, MODEL-10, ENC-7, SAFE-4 and SITE-7 on 2026-12-04, and FIND-3, FIND-4 and BOT-14 on 2026-12-05. PAR-1 to PAR-17 and DUE-1 to DUE-30, added on 2026-12-06, gate the second pass instead (10.7). 10.7's gates: P2 holds the release too, with no waivers for depth or rare gear. Priorities set only the order. |

#### Section 10's opening

*Into section 10's opening: the counts and the dated paragraph.*

This section plans **183 tests** in 23 areas: 55 P0, 114 P1 and 14 P2. It assumes the first version is all of
DESIGN.md (M0 to M10) and DESIGN-COMPUTE.md (M11 to M16). Each test is one use case from the designs, followed from a
person's first act to the result they see. None of it is written yet. A test's "Builds on" line names what exists.

Six tests joined on 2026-12-03, for owner decision 821 and CO-53 to CO-55: MODEL-7 to MODEL-9, GATE-4, PAY-7 and
SAFE-3. Three joined on 2026-12-04, for CO-56, CO-57, UI-27 and UI-28: BOT-7, BOT-8 and PROG-3, and ENC-2 gained a
hold for `bash`'s `timeout_s`. Seven more joined later that day, for the amplifiers (CO-58 to CO-60, UI-29 to UI-31):
BOT-9 to BOT-12, MODEL-10, ENC-7 and SAFE-4. Two more joined that evening, for the console and the CLI page (CO-61 to
CO-63, UI-32 to UI-36): BOT-13 and SITE-7. Three joined on 2026-12-05, for ripgrep over EVS and the intent amplifiers
(CO-64, CO-65): FIND-3 and FIND-4, which the owner asked for that day ("I want to add searching files with rg, and
making sure updates get reflected in the local searches, to the INTEGRATION.md cases"), and BOT-14. Seventeen joined
on 2026-12-06 for CO-67, parallel by default, and CO-68: PAR-1 to PAR-17. They gate the second pass, not version 0
(10.7), as the owner asked that day: "this design change will be implemented after the current design lands. Can we
mark design changes going forward in an addendum of changes to land in the second pass?" BOT-6 and PROG-3 each changed
a step with them, for CO-68 and D-PAR-12. Thirty more joined later that day for CO-69 and CO-70, deadlines, the
critical first pass and every host's resources: DUE-1 to DUE-30, which gate the second pass too, after the PAR tests.

## 4. No work left behind: open questions and unmerged work (CO-72, UI-45)

### The owner's words

> CO-72: "One issue that happens a lot in claude code is there are open questions that get dropped and completed work that never gets merged. I frequently ask for all remaining open questions, and all remaining unmerged work, to review work that is just sitting there. Can we automate this idea of not leaving any open threads and unmerged work into our harness? I think it starts by tracking open questions and unmerged work, so the user can make an explicit decision to finish it or drop it." (2026-12-07)

> UI-45: "Also i think the idea of "no work left behind" should have a ui afoirdance, where there is an indicator of open questions and unmerged work at all times, that the user can review." (2026-12-07)

> CO-73: Asked CO-72's questions one at a time: Q-THR-1 "Runs, attached, folders (Recommended)"; Q-THR-2 "Finish or Drop only (Recommended)"; Q-THR-3 "One preview, one approval (Recommended)"; Q-THR-4 "Archive 30 days, then delete (Recommended)"; Q-THR-7 "Two, keep Needs you (Recommended)"; Q-THR-8 "No, age shows in the indicator (Recommended)"; then, asked for UI-46's line on ur.io/cli, "Stay in view until you decide (Recommended)"; then, asked whether the person may mark a thread "keep open", so it stays counted and listed but stops turning amber, Q-THR-12 "No, Finish or Drop only (Recommended)"; then, asked whether the ur daemon, outside the Harness and starting no process (CO-6), may read git state in the person's own folders and remove what they drop, "Yes, the daemon reads and drops (Recommended)"; then, asked to approve the change to Q-HARN-19, "Approve (Recommended)" (2026-12-07)

Drafted 2026-12-07; its owner questions decided the same day (CO-73); lands in the second pass, after entry 3.

### Summary

Nothing a run leaves goes untracked. Every question still open when a run ends, the agent's own or one the person asked that the result didn't answer, and all unmerged work, in git or among the Harness's own leftovers, becomes an open thread, kept in the person's encrypted storage on all their devices until the person finishes or drops it, or evidence shows it done.
Each run ends with a check, the Harness's code rather than a rule in the prompt, that files what the run leaves; a guided run gets one follow-up to file what it missed, and nothing asks the agent to push. A scanner outside the Harness reads git itself, read-only, in attached harness sessions and in folders the person adds, never the whole disk, and a thread closes only on evidence, squash and rebase merges included.
An indicator, "2 questions · 3 unmerged", is on every surface at all times beside Needs you, amber only once a thread has waited on the person 7 days, and opens the review, one list across runs, sessions, devices and harnesses. Finish does the work after a preview, Finish all after one approval; Drop archives first, restorable for 30 days.
No notification by default and no snooze; programs finish their own threads only within a standing approval. The bench measures what each model and harness leaves behind, false filings included.

### To become DESIGN-COMPUTE.md §36

Folded in, this is `## 36. No work left behind: open questions and unmerged work`, after §35 and before Appendix A, each `####` heading below becoming `###`.

#### 36.1 Purpose and scope

On 2026-12-07 the owner named a problem that "happens a lot in claude code": "there are open questions that get dropped and completed work that never gets merged". The owner works around it by asking "for all remaining open questions, and all remaining unmerged work, to review work that is just sitting there", and asked the Harness to do it: "Can we automate this idea of not leaving any open threads and unmerged work into our harness? I think it starts by tracking open questions and unmerged work, so the user can make an explicit decision to finish it or drop it." (CO-72). For the apps, the owner asked for "an indicator of open questions and unmerged work at all times, that the user can review" (UI-45). The owner calls it "no work left behind".

In short: an open thread is one open question or one piece of unmerged work, kept in the person's encrypted storage until the person finishes or drops it, or evidence shows it done (36.5). Questions come from the agent, asked or left in its last message, and from the person's own asks that a result didn't answer (36.6). Unmerged work comes from reading git and from the Harness's own leftovers (36.7), in the Harness's runs, attached harness sessions and folders the person adds (36.8). A thread closes only on evidence, and work that vanishes unmerged stays in view until the person confirms it (36.9). Each run ends with a check that files what it leaves (36.10). An indicator, always shown on every surface, opens the review (36.11), where Finish does the work (36.12) and Drop archives it first (36.13). A session that starts where threads are open says so, and its agent knows them (36.14). Reminders stay quiet by default (36.15), programs finish their own threads only inside a standing approval (36.16), and the bench measures what each model and harness leaves behind (36.17).

It changes what a run must account for when it ends, never what an agent may do: approvals, taint, budgets, profiles and the record keep their rules, nothing outward runs before its approval, and only the person drops a thread. CO-6 holds, as the owner kept it (CO-71) and confirmed for this entry (CO-73, "Yes, the daemon reads and drops (Recommended)"): the scan of the person's own folders is the daemon's, outside the Harness, read-only and starting no process, and no agent reads those folders through it (36.8); work in them is finished by a run in the person's own harness session there (36.12).

**What the model sees.** As §34.1 divides them: the folder's open threads, and those recently dropped, at a session's start (36.14); `threads_list` and `thread_file` (§7.5); guided mode's one follow-up at the end of a run (36.10); and the paragraph that teaches them. The scan, the indicator, the review, Finish's preview and Drop do not.

#### 36.2 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-THR-1 | Every open question is tracked until it is answered, withdrawn or dropped by the person: the agent's, asked through `ask_person` or in its prose, and the person's own that a run left unanswered | CO-72: "open questions that get dropped" |
| R-THR-2 | All unmerged work is tracked until it is merged or dropped: in git, uncommitted changes, unpushed commits, branches not in the default branch, worktrees and children's copies, stashes and open pull requests; and the Harness's own leftovers, later lists, parked calls past their run, unread job results and undelivered checkpoints | CO-72: "completed work that never gets merged" |
| R-THR-3 | Nothing leaves the list silently: only the person's Finish or Drop, or evidence that the thread is done, closes it, and every close is recorded with who, when and the evidence | CO-72: "so the user can make an explicit decision to finish it or drop it" |
| R-THR-4 | An indicator of open questions and unmerged work is shown at all times on every surface, and opens the review | UI-45: "an indicator of open questions and unmerged work at all times, that the user can review" |
| R-THR-5 | The review is one list across runs, sessions, devices and attached harnesses: each thread with what it is, where, how old, and Finish or Drop; whole groups finished or dropped at once | CO-72: "to review work that is just sitting there" |
| R-THR-6 | Finish does the work: it answers a question, or takes the recommended answer, or checks, commits, merges by the repository's practice and pushes, with the usual approvals; Drop can be undone, the work archived before anything is deleted | CO-72: "finish it or drop it" |
| R-THR-7 | A run never ends with its loose ends untracked: its end files every thread it leaves | CO-72: "automate this idea of not leaving any open threads" |
| R-THR-8 | Measured: threads opened, finished and dropped, how long they stayed open, those the scan found that the agent didn't file, and those filed that weren't open threads, per model and harness | the bench decides (§31.4) |

#### 36.3 What exists (2026-12-07)

| Fact | Citation |
|---|---|
| `ask_person` asks and goes on; a question waits in its card and in Needs you, which shows only while something waits; the agent may withdraw a question it has settled; a run no one attends takes the recommended choices and lists them | §33.5, §34.7; DESIGN-UI.md T32, CN6, UI-32, UI-36 |
| The intent note: `ask`, `goal`, `done`, `first_pass`, `later`, `deadline`, `estimate` and `unclear`, shown as "What I understood"; nothing lists the person's own questions one by one, so an unanswered one can vanish | §33.6, §35.6; DESIGN-UI.md T33 |
| Parked calls outlive their run; jobs, whose results come as messages; writer children's copies on `ur/<parent>/<child>`, merged and checked | §34.6, §34.8 (CO-67) |
| The later list outlives the run as the next plan; "tried, not kept"; checkpoints; Overdue | §35.7, §35.9 (CO-69) |
| A local workspace is removed when its run ends; anything kept goes to EVS | §7.5 |
| Attached sessions: their hooks report each session at its start and end; the record keeps Claude Code's and Codex's transcripts; the gateway records each call whole | §7.12, §24.8; DESIGN §16.7 |
| Runs, their history and their records live in the person's vault, read by every device of theirs and their enclaves | §7.7, §24 (CO-48) |
| Programs on schedules, inside a standing approval | §29.10 |
| Outcome checks before a run ends, the agent's own "done" never counting; the reviewer's delivery consult | §31.7, §31.10 |
| The bundled git: `ur://` remotes alone, no process, and nothing a repository's config names ever runs | §13.4, §13.7 |
| The owner's rules for the screens: a key does one thing; minimal messages; the recommended option first; size-adaptive display | DESIGN-UI.md UI-36, UI-43, UI-28 |

What is missing: anything that tracks questions or work across runs and sessions. When a run ends, what it leaves is visible only by asking, and a local workspace's unsaved work ends with it.

#### 36.4 What the research shows (2026-12-07)

Each paper's figure below was checked against its PDF on 2026-12-07. The notes are in factury's research/papers, one per paper, each with a row in its index. The papers' findings, with what wasn't read or relied on, are summed up in [research_notes/No work left behind/papers.md](research_notes/No%20work%20left%20behind/papers.md); how harnesses handle loose ends today, and what people report of it, in [practice.md](research_notes/No%20work%20left%20behind/practice.md) beside it, cited here as the practice notes, by section.

- **Work is left silently, so the Harness files it.** More than 65% of contributors who couldn't finish a pull request "just left" it (PR abandonment 2022, p. 11), most "without any explanation" (Wasted contributions, 2110.15447, p. 16). People rarely write subtasks down: 10,311 users viewed a task list, and 11 created a subtask (Resumption strategies 2011, p. 24). Unfinished tasks aren't remembered better than finished ones, a ratio of 0.99 (Zeigarnik meta-analysis 2025, p. 7). In practice, finished work ends uncommitted "with zero signal that it exists", and in one report the model itself said "If it isn't executed by code, assume it won't happen consistently" (practice notes, 2.6). Supports R-THR-7, D-THR-10 and Q-THR-5: the Harness's check, not a rule in the prompt.
- **Much agent work sits unmerged.** By our arithmetic on its Table 5, 29.7% of Copilot's and 27.1% of Cursor's agent pull requests were still open when the data was collected (AI Teammates, 2507.15003, p. 12), and so were 8.9% of 8,106 agent fix pull requests, 21.8% of Copilot's (Unmerged fix PRs, 2602.00164, p. 3). Finished work waits on a merge: "approved but never merged" was 6.5% of abandonment reasons (Wasted contributions, p. 17), and "final approval pending" 14.39% of code-level stall reasons (PRs go silent, 2609.22625, p. 12). Supports R-THR-2 and D-THR-3: open pull requests are unmerged work.
- **Close only on evidence, and say who closed.** After adopting a stale bot, projects had 14% fewer active contributors a month and merged 24% fewer pull requests a year on, associations from interrupted time series (Stale bot, 2305.18150, pp. 11, 19); integrators call closing on inactivity unsafe, since authors come back and a wrong close demotivates them (PR abandonment 2022, p. 9). Agent pull requests are closed without saying why: 33.1% of sampled rejections had no observable rationale (Merged or rejected, 2605.22534, p. 3), 64.1% of rejected Claude Code pull requests closed with no comment (Agentic coding PRs, 2509.14745, p. 11), and 38% of failed agent pull requests closed with no meaningful human interaction (AIDev, 2601.15195, p. 4). Supports D-THR-5: gone unmerged names who closed it, or "unknown", as "represent uncertainty when it is absent" asks (Merged or rejected, p. 4).
- **Age counts from the last activity, while a thread waits on the person.** "Time-based stale detection is insufficient" (PRs go silent, p. 21), and more stalls wait on the reviewer, 32.86%, than on the author, 20.27% (p. 15); projects exempt "on hold", "needs review" and "waiting for CLA pass" from staling, each in 58.4% of configurations with settings for pull requests (Should I stale 2019, p. 3); and 86 of 119 negative verdicts on an early Nudge came from ignoring recent activity (Nudge, 2011.12468, p. 13). Supports D-THR-1's waits-on and D-THR-6's age. No study supports a threshold: stale bot's defaults are 60 days to stale and 7 to close, projects setting a median of 14 days (Should I stale 2019, p. 2), and 20 projects ranged from 14 to 270 days (Stale bot, p. 8). So 7 days is a color that closes nothing, and the bench can tune it.
- **A quiet count, always in view.** People went back to windows that stayed more visible significantly sooner (Disruption and recovery 2007, p. 6), and its authors propose reminders "in a visible area that can be scanned" without "further disruptions" (p. 9). Taking signals away without control backfired: no notifications raised anxiety, d 0.56 (Batching notifications 2019, pp. 89, 91), and with notifications off, 8 of 20 people checked 130.6% more often on their own (Notifications and awareness 2010, p. 3). "The more information-rich the alert becomes, the more like an interruption it becomes" (Preparing to resume 2003, p. 601). Supports D-THR-6, Q-THR-6 and Q-THR-7: a bare count, apart from Needs you.
- **Precision over recall.** An indicator that lights on finished work is soon ignored: a harness's unread dot came to show "whenever Claude sent the last message, even when the conversation is simply over", and "it no longer carries any signal and I've started ignoring it" (practice notes, 2.8). Supports D-THR-6's count of open threads from the records, each counted once, and Q-THR-9's precision first.
- **Remind rarely, and never with the same backlog.** In a randomized trial, one targeted reminder for each overdue pull request cut average lifetime from 197.2 h to 77.7 h, −60.62%, for the 4,383 pull requests given the full service, while reminders that ignored context drew 53% negative verdicts (Nudge, pp. 23 to 24). Each extra repeated reminder cut acceptance by 30%, IRR 0.70, and after a first override 87.9% of repeats were overridden too (Alert fatigue 2017, pp. 5 to 6). Three batches a day helped where hourly ones did almost nothing (Batching notifications 2019, pp. 88 to 90), and programmers ranked prospective reminders last of the tools offered, 2.7 of 5 (Resumption strategies 2011, p. 29). Supports D-THR-12: no notification by default, and an opt-in digest at a set time naming only what changed.
- **Finish one thread at a time in a repository, checked for conflicts.** Replayed with `git merge-tree --write-tree`, 19.8% of same-agent pull request pairs open together conflicted, and 41.7% of cross-agent pairs (Agent PR conflicts, 2607.04697, p. 3); valid pull requests "become unmergeable as the target branch evolves" (Agentic coding PRs, p. 18); and merge issues were 14.1% of abandonment reasons, after reviews long enough to leave the work outdated (Wasted contributions, pp. 17 to 18). Supports D-THR-8: one thread at a time within a repository, the preview's conflict check, and a drifted branch brought up to date first.
- **Show what's open, to the agent too, and a backlog as one group.** Duplicated or already-done work is a leading reason agent pull requests die: 23% (AIDev, p. 4), 22.1% (Unmerged fix PRs, pp. 3 to 4) and 12.0% (Agentic coding PRs, p. 11). A stale bot's install comments on every inactive pull request, "a lot of noise for everyone who is watching" (Don't disturb me, 2103.13950, p. 12), and noise was the central complaint of 12 of 21 interviewees (p. 7). Supports D-THR-11: open threads, recently dropped ones and open pull requests in the agent's context, and a first scan's backlog as one group.
- **Archive first, with a way back.** Abandoned work keeps its value: 66.7% of integrators assign a successor, and 84.6% of contributors would pick one up, depending on the case (PR abandonment 2022, pp. 9 to 10); any close needs "a clear path for reactivation" (PRs go silent, p. 21). A git bundle holds refs and commits, not the index, the working tree or the stash (git-bundle(1)), and cleanup has destroyed work: a forced worktree removal deleted ignored files, "days of paid model output", and a cleanup force-deleted every branch that contained a commit (practice notes, 2.3). Supports D-THR-9.
- **Read git itself, against the remote's fresh state.** In one person's logs, agents made worktrees with raw `git worktree add` 27 times for each one made through the harness's own tool (practice notes, 2.2), and the one end-of-run git check that shipped misfired both ways on stale remote-tracking refs, and told agents to push, branch and amend for nothing (practice notes, 2.9). `git cherry` misses a squash of several commits (git-cherry(1)). Supports D-THR-3's scan, its freshness and its order of evidence, and D-THR-10's rule that the check never asks for a git action.
- **Questions vanish when they don't block.** Asynchronous question cards were dismissed when the final message rendered, later turns replaced an unanswered question box, and unanswered cards were taken as "Yes" (practice notes, 2.4); a button that sends more than it shows was the most-reacted complaint read (practice notes, 2.8); and after compaction an agent wrote "answered" in its notes without replying (practice notes, 2.5). Supports D-THR-2, the whole answer shown before "Use the recommended answer" sends it, and silence never counting as an answer (D-THR-8).

**Cautions.**

- **A plan stands in for finishing only when it's carried out.** A specific plan removed intrusive thoughts about as fully as finishing, 1.77 against 1.82 done and 3.00 unfinished (Masicampo & Baumeister 2011, p. 3); but the relief depended on following the plan through, in Study 4 (pp. 10 to 11), vague deferral didn't help, 3.37 against 2.14 (pp. 12 to 13), a plan didn't ease anxiety, 4.11 against 4.06 with a plan and 3.15 done (p. 12), and a plan "may push a goal out of one's mind" (p. 15). Marking for later is a weak promise: about 14% of email marked for later got a later reply (Email deferral, 1901.04375, pp. 6 to 7). So "later" is no third choice (36.19), as the owner decided (Q-THR-2, Q-THR-12).
- **People do go back when they can.** Interrupted tasks were resumed at a weighted 67.00% (Zeigarnik meta-analysis 2025, p. 8), and 77.2% of interrupted work came back the same day, 82.0% of what the person was accountable for against 43.8% of what they only helped with (Fragmented work 2005, p. 326); agent-made work is likely the second kind, by our inference. The list is a way back, not a scold.
- **Not our setting, and not every claim holds.** Most figures come from team pull requests on public repositories; Nudge's setting is someone waiting on a pull request, not a person's own leftovers; and no study tests a weekly cadence or any aging threshold. Studies pool still-open with closed-unmerged pull requests, AIDev's "not merged" including open ones (p. 3) and Agentic coding PRs excluding 54 open ones as survival bias (pp. 5, 21), so the bench counts them apart (36.17). The PDFs corrected four claims: Nudge's 60.62% is for the 4,383 pull requests given the full service, not the abstract's 8,500 (p. 23); Masicampo & Baumeister's Study 4 contradicts the popular claim that a plan needn't be carried out; AIDev's "a majority" closed without review is 38% (p. 4); and Batching notifications 2019's abstract contradicts its Table 2 on stress and productivity, which the figures above follow. Not relied on, since they couldn't be read or disagree with themselves: AgenticFlict's 27.67% of agent pull requests conflicting with their base, Smit 2016, Shan et al. 2022, and Minh et al.'s two rates for "ghosting".

#### 36.5 Open threads

An open thread is one thing left open: a question, or a piece of unmerged work (D-THR-1). The person sees it and decides; nothing else closes it but evidence that it's done.

```text
kinds     question: a question the agent put to the person, through `ask_person` or in its last message, or
          one the person asked that the result left unanswered (36.6); work: unmerged work in a repository,
          uncommitted changes, unpushed commits, a branch not in the default branch, a worktree or a stash
          holding any of these, or an open pull request; and the Harness's own leftovers, a later list, a
          parked call past its run, a job's unread result, a checkpoint never delivered (36.7)
fields    an id; the kind and what it is; the source, a run, an attached session or a folder the person added,
          with the device, the harness and the model; a title, at most 120 characters, the agent's where it
          filed the thread, else the Harness's own, "fix-login: 3 commits not in main"; why, at most 300, the
          agent's; its next step, in a few words, "merge fix-login into main"; where, the repository by its
          folder or `ur://` path, the branch, the paths, the pull request or the message; when it opened, its
          last activity, and when a scan or an event last saw it; its state; and at its close, who closed it,
          when, and the evidence
waits on  the person, a reviewer, CI or upstream: a pull request waiting for another person's review or its
          checks waits on them, as the host tells through the person's connection (36.8), and everything else
          waits on the person; a thread's age counts from its last activity, and only while it waits on the
          person (36.11)
states    open; finishing, while Finish's run works or a pull request it opened waits; finished; dropped; and
          gone unmerged, for the person to confirm (36.9)
one       one thread for one thing: the agent's filing and the scan's finding of the same branch, stash or
          question meet in one thread by where it is, and a thread seen again keeps its id; closing one thread
          never closes another (36.9)
kept      record kind 61, `thread`, in the person's vault (Appendix D): each change appends a version naming
          the one before, and the newest holds, as kind 58's programs do; written only by the daemon or the
          sdk of the person's own devices and enclaves, never by `record_append` or an agent's own write;
          sealed on the device, so servers see ciphertext, as for every record entry (36.18)
read      every device of the person's and their enclaves read the list, on Community from the network's
          current store (§7.7); the indicator, the review, `ur threads` and the sdk's `Threads()` draw from
          these records, never from a scan made to draw them, and `thread` events carry each change (§7.6)
```

#### 36.6 Where questions come from

A question is open while it waits for an answer that its run ended without (D-THR-2):

```text
asked     an `ask_person` question still waiting when its run ends, stopped, at its deadline (§35.9) or done
          without it: its card (DESIGN-UI.md T32) stays answerable, and the thread is that card; answering it
          continues the run that asked (§24.7), the answer as its next message; a question the agent withdrew,
          or one a run no one attended decided for the person (§33.5), opens none
prose     a question to the person left in the run's last message, which the person can answer only in a new
          prompt: guided mode's prompt says to ask through `ask_person`, and the end check files any left in
          the last message; in lean mode a deterministic check of the last paragraph finds them, a sentence
          put to the person that ends with a question mark, such as "Should I…", "Shall I…", "Want me to…",
          "Do you want…" or "Would you like…", from a list the bench keeps (§33.12), tuned for precision; a
          false one is dropped in one step (Q-THR-9)
asks      the intent note gains `asks` (§33.6): each question or request in the person's prompt, in their
          words, up to 10 of 200 characters each; the agent's last plan marks each answered, saying where, its
          last message, a file or a commit, or files it with `thread_file` and why; in guided mode, where the
          person's prompt holds a question, the end check holds the run to it, filing each ask left unmarked;
          in lean mode `asks` is offered, and required only where the bench finds the model gains, as
          Q-INTENT-2 has it for the other fields
checked   a mark of answered is the agent's claim, as its "done" is (§31.7): the reviewer's delivery consult
          checks each against the result and names any it didn't answer, which the end check files (§31.10);
          with no reviewer, the result shows each ask with the agent's mark, and the bench measures how often
          each model's marks are wrong (36.17)
closed    by the person's answer, in the card, the console or `ur threads`; by the agent's withdrawal while
          its run goes on; for a question in a last message, by the person's next message in that session,
          which had it in view; or by Drop; never by silence or age, and no answer is ever taken from a card
          left unanswered
```

#### 36.7 Where unmerged work comes from

Unmerged work is what a run or session made that hasn't reached where the person keeps work: the repository's default branch, pushed (D-THR-3). The scan reads it from git, and the Harness knows its own leftovers:

```text
scan      at a run's end the Harness scans every repository the run touched and its children's copies, and the
          scanner (36.8) scans attached sessions' folders and the folders the person added; each scan reads
          git itself, never only the Harness's own records, since agents make worktrees with git's own
          commands, and lists for each repository: uncommitted changes, staged or not, and untracked files git
          doesn't ignore; commits that no remote ref holds; the person's branches whose commits aren't in the
          default branch; every worktree, wherever it is, a worktree under a temporary folder marked at risk;
          stashes; and open pull requests, where the person's connection to the host reads them (36.8)
pushed    a commit counts as pushed when any ref of the remote holds it, not only the branch's own upstream; a
          branch with no upstream whose commits no remote ref holds is unpushed; this is decided against the
          remote's fresh state, its branch heads read through the person's connection to the host at the scan
          (36.8), and for an EVS repository its heads read at once (§13.4); without a connection, against the
          remote-tracking refs, the thread saying how old they are
whose     the person's own work only: local branches, and branches on a remote that their runs or sessions
          pushed; never another person's branch on a shared remote
merged    a branch is merged on the first of these that holds: (a) its commits are reachable from the default
          branch, local or remote; (b) the host reports a merged pull request whose head is the branch or its
          tip; (c) each of its commits is patch-equivalent to one in the default branch by `git cherry`'s
          patch ids, which catches rebase merges; (d) the patch id of its whole diff from its merge base
          matches a commit in the default branch, which catches a squash merge without a pull request, since
          `git cherry` alone misses a squash of several commits; otherwise it stays open; a squash whose
          conflicts were resolved by hand matches none of these, and the person closes it in one step; a
          deleted remote branch is a hint the review shows, never proof
default   the remote's HEAD, else `main`, then `master`; the person may name another for a repository, such as
          `develop`, in Settings › Agents; the default branch itself is never a thread when it is only behind,
          and neither is a branch with no merge base, such as `gh-pages`
harness   the Harness's own leftovers come from the run's state, not git: its later list (§35.9); a parked
          call still waiting when the run ends (§34.6); a job whose result the run never read (§34.6); a
          checkpoint never delivered (§35.7); and children's `ur/<parent>/<child>` branches not merged back
          (§34.8)
workspace a local workspace is removed at its run's end (§7.5) only after its repositories' uncommitted
          changes and unpushed commits are pushed to EVS on a branch of the run's own, `ur/<run>/open`, which
          is filed, so nothing in a workspace is lost unseen; later work reverted as "tried, not kept" is
          pushed first to `ur/<run>/tried/<n>`, which the later list's thread names (§35.7, §35.9)
```

#### 36.8 Attached sessions and added folders

The owner decided whose work is tracked (Q-THR-1, CO-73: "Runs, attached, folders (Recommended)"; D-THR-4):

```text
whose     the Harness's own runs, on the person's devices and in their enclaves; attached harness sessions
          (§7.12), Claude Code, Codex and the others; and the folders the person adds, such as one that holds
          all their repositories; never a disk's root, the person's home folder itself or the whole disk
adding    only the person's own act adds a folder: Settings › Agents › Folders, or `ur threads add <dir>`,
          read from /dev/tty with no harness process among its ancestors (DESIGN §5.8); its repositories are
          found 4 levels down at most, past hidden folders and dependency folders such as `node_modules` and
          `vendor`; `ur threads remove <dir>` stops it
sessions  an attached session's hooks report its working folder at SessionStart (§7.12); its repository is
          scanned at each run's end in it, at the session's end, and once it has been idle an hour; its last
          message is checked for a question to the person (36.6) from what the record keeps of its transcript,
          for the harnesses whose transcripts it keeps, Claude Code and Codex (§24.8)
scanner   a part of the daemon outside the Harness, on the device that holds the folder: it reads git's own
          files with the bundled git, read-only (§13.4), starts no process, and runs nothing a repository's
          config names, no hook, filter or fsmonitor (§13.7); no agent or tool calls it, and nothing it reads
          leaves the device but the sealed thread records (36.18); so CO-6 and IC-7 hold, the Harness opening
          no host path and starting no process
when      at each run's and session's end; for an added folder every 15 minutes while the device is in use, at
          background priority (§35.19), one repository at a time; a state in an added folder is filed once it
          has stood an hour unchanged, so work in progress doesn't flicker into the list
hosts     a repository's host is read through the person's connection to it (§25), once the host's definition
          is in the signed policy with read access to branches and pull requests, a policy update (§25.4): its
          branch heads for 36.7's pushed, and its pull requests for merged; without one, the remote-tracking
          refs as they stand, whose age the thread shows, and a branch is judged by the default branch alone;
          the scan never uses the person's own git credentials or the system git
```

#### 36.9 Closing on evidence

Nothing leaves the list silently (R-THR-3, D-THR-5):

```text
evidence  a thread closes by itself only on evidence, which its close records: for a question, the person's
          answer, the agent's withdrawal while its run goes on, or the person's next message in that session;
          for work, 36.7's merged or pushed, as the case needs, or the Harness's leftover settled, a parked
          call decided, a job's result read, a later list's items done in a later run
one       each close is the thread's own: a merge closes the threads whose work it holds, never the run's
          other threads, so a later list, a planned follow-up or another branch of the same run stays open
never     nothing else closes a thread: not an agent's word that it is done, not the end of a run or a
          session, not age
seen      a thread closed on evidence stays in view for 7 days under the review's Recently closed, with what
          closed it, such as "merged as 4f2a9c1 into main" or "your answer: B", so an automatic close is seen,
          never silent; a dropped thread stays restorable for 30 days under Dropped (36.13)
gone      a pull request closed unmerged, or a branch deleted while its commits are found nowhere else, makes
          the thread gone unmerged, naming who closed it where the host says, the person, someone else or a
          bot, and otherwise "unknown": it stays in the list, counted, until the person confirms it with Drop,
          or brings the work back with Finish, from the commits git still holds or the pull request's head
          where the host keeps it; it never vanishes
again     a thread the person dropped isn't filed again while what it names stays as it was; new commits on
          that branch open a new thread
```

#### 36.10 The end-of-run check

A run never ends with its loose ends untracked (R-THR-7, D-THR-10). The check is the Harness's code, never a rule in the prompt alone, since a rule stated only in the prompt doesn't hold (§35.4):

```text
when      when the agent replies without calling a tool, beside the outcome checks (§31.7, §34.10); and when
          the run ends otherwise, stopped, at its deadline (§35.9) or failed, from what the record and the
          scan show
gathers   its `ask_person` questions still waiting; questions in its last message; asks left unanswered
          (36.6); the scan of every repository it touched and its children's copies, against the remotes'
          fresh state (36.7); its later list, parked calls, unread job results and undelivered checkpoints
filed     the agent files what it leaves with `thread_file` (§7.5), each with a title and why; a thread the
          check finds that the agent neither filed nor finished is marked found, which the bench counts
          (36.17)
guided    in guided mode a run can't report done with a found thread unfiled: the check sends one follow-up,
          "Before you finish, 2 things are left open: branch fix-cache isn't merged, and your last message
          asks a question. File each with thread_file and say why it's left. Don't merge, push or delete
          anything for this.", and after the agent's next reply the Harness files whatever is still unfiled
          itself (Q-THR-5)
lean      in lean mode the Harness files them itself, with no follow-up (Q-HARN-33)
never     the check files threads and never tells the agent to run a git action; it never loops: one follow-up
          at most, and a thread it can't decide, a repository it can't read or a remote it can't reach, is
          filed marked unverified, and the run ends
children  a child's check runs as any run's, and its threads go to its parent in its answer: the parent
          finishes them or leaves them, and the root run's check files what is left, each naming the child
result    the result comes whole first, then "Left open: 1 question, 1 branch not merged", each item with its
          next step and with Finish and Drop, a work thread opening on its diff and a summary of the change,
          never in place of the result and never repeating a question the result already asks (DESIGN-UI.md
          T29); `agent_end` carries the list (§7.6); a run that leaves nothing says nothing of it
```

**Taught** (D-THR-10). The guided prompt gains a paragraph, beside §34.12's and §35.8's:

```text
Before you finish, account for what you leave. Put every question for the person through ask_person,
never only in your last message. In your last plan, mark each of the person's asks answered, saying
where, or file it. Work you leave unmerged, a branch, a stash, or changes not committed or not pushed,
is finished only if the task asked for that; otherwise file it with thread_file and say why it's left.
Never merge, push or delete work just to clear the list: the person decides with Finish or Drop.
```

#### 36.11 The indicator and the review

The owner asked for "an indicator of open questions and unmerged work at all times, that the user can review" (UI-45; D-THR-6, D-THR-7). It favors precision over recall: one count it can't back with an open thread teaches people to ignore it.

```text
indicator always shown, on every surface: in the console, a pill at the pills' right end; in the apps and
          ur.io's web app, in the bot's top row, beside the compute balance; in the desktop menu, a row of its
          own (DESIGN-UI.md); it reads "2 questions · 3 unmerged", questions the open question threads and the
          agents' questions waiting now, unmerged the open work threads, each counted once, from the records
          alone; narrow windows show the total, "5 open"; at zero a quiet "Nothing left behind" (Q-THR-6)
age       a thread's age counts from its last activity, and only while it waits on the person (36.5); past 7
          days of that, its age in the review and the indicator's number turn amber, until it is finished or
          dropped (Q-THR-8, Q-THR-12); threads that wait on others don't age; no study supports 7 days in
          particular, and the color closes nothing (36.4)
beside    Needs you keeps its rule, shown only while something waits now (DESIGN-UI.md CN6, UI-32); the
          indicator is always shown and counts everything open, and its review lists what waits now first
          (Q-THR-7)
review    the indicator opens the review (DESIGN-UI.md T35, CN9), whose groups follow whose move it is:
          Waiting on you, what waits now and the questions; then each folder or repository's threads,
          questions first, oldest first; then Waiting on others, the threads that wait on a reviewer, CI or
          upstream, counted and listed, never amber; then Recently closed and Dropped (36.9); each row its
          title, next step, where, age and source, with Finish and Drop; a group's and the whole list's Finish
          all, which previews first (36.12); its size tiers as every list's (DESIGN-UI.md)
keys      in the console the review is a pill's takeover: Up and Down choose, Enter opens a thread, whose
          choices, Finish first, then Drop, are under the arrows, Enter choosing; Escape goes to the prompt,
          and no key changes meaning (CO-63); `/threads` opens it
cli       `ur threads` lists them as the review groups them, with ids; `ur threads finish <id>|--all [--repo
          <dir>]`, `ur threads drop <id>` and `ur threads restore <id>` print the preview and read the
          person's approval from /dev/tty (§15.1)
```

#### 36.12 Finish

Finish does the work (R-THR-6, D-THR-8):

```text
question  the agent's question opens its card (T32); "Use the recommended answer", where it has one, shows the
          whole answer it will send first, and one tap sends it; the answer continues the run that asked
          (§24.7); the person's own unanswered ask continues the run that left it, the ask as its prompt
work      a run with the thread as its task: check, commit, merge by the repository's practice, then push;
          where the work is: the Harness's own work in EVS, a Harness run on the device the person finishes
          from, or in the enclave that made it; a folder on one of the person's devices, a run sent to an
          attached session there (§7.12), the harness that made the work first, §34.11 starting a new session
          where the open one is busy; with no session open there, the row says "Open Claude Code or another
          harness with sidecar on dana-laptop to finish this", and the thread stays open, nothing waiting on
          it
practice  learned from the repository's history and kept for the repository in the person's vault: merge
          commits on the default branch mean `merge --no-ff`, merged pull requests mean a pull request; with
          neither, Finish opens a pull request where the person's connection to the host takes one (§25), and
          otherwise asks once, "Merge into main and push, or open a pull request?", and remembers the answer
          (Q-THR-11)
update    a branch that drifted from the default branch is first brought up to date with it, by the
          repository's practice, since valid work becomes unmergeable as the target moves (36.4)
checks    then the run checks, by the run's outcome checks (§31.7): a failed check leaves the thread open, its
          row saying why, "tests fail: 2", and nothing is merged
approval  Finish is the person's act, and its preview says what will be committed, merged and pushed
          (DESIGN-UI.md T36); outward steps ask as usual, a push's approval or a harness session's prompt,
          unless an approval covers them: Finish all's, or a repository's standing one (below)
finishing the thread is finishing while its run works and while a pull request it opened waits, a pull request
          waiting on someone else's review in Waiting on others; it closes on the evidence, the merge commit
          or the merged pull request (36.9)
all       Finish all, for a group or the whole list, is one plan: a run for each repository, the repositories
          at once (§34.8), but within a repository one thread at a time, its checks run again after each; its
          preview lists, for each repository, what will be committed, merged and pushed, and a conflict check
          of each merge against the current default branch, the three-way merge `git merge-tree --write-tree`
          makes, done in memory by the bundled git, writing nothing (§13.4); the person approves it once,
          outward kind 30, `threads_finish` (§16.3), on an approval-capable device, and that approval covers
          the batch's outward steps; in an attached session whose harness lets a hook allow a command, Claude
          Code's PreToolUse among them, sidecar's hook allows exactly the previewed `git` commands, in that
          repository, for that run, and the session's other prompts come to the person as before (Q-THR-3)
standing  "Always for this repository" on the approval makes it a standing approval for that repository's
          Finish, which Settings › Agents lists with Revoke; a repository with one skips the approval
```

#### 36.13 Drop

Drop can be undone (R-THR-6, D-THR-9; Q-THR-4, CO-73: "Archive 30 days, then delete (Recommended)"). A git bundle holds refs and commits only, not the index, the working tree or the stash, so Drop archives those as refs first:

```text
question  it closes as dropped; a default the agent said it would take stands, though it authorizes no outward
          or paid action without the usual approval, and the run isn't continued
shown     first, what would be lost (DESIGN-UI.md T37): the commits found nowhere else; the uncommitted
          changes, staged or not; the untracked files; each stash; and the ignored files the removal would
          delete, with their sizes, which no archive keeps
archived  then one bundle in the person's vault, kept 30 days and restorable: the branch; the working tree,
          untracked files included, committed to an archive ref through a temporary index, the branch left as
          it is; and each stash entry as an archive ref
removed   only then the branch, the worktree or the stash the thread names, and nothing else: never a branch
          found by which branches contain a commit, and never a worktree by force; where anything in it
          changed after the sheet listed it, the removal stops and the sheet shows it again
who       the removal is the person's act: on the device that holds the folder, the daemon carries it out with
          the bundled git (§13.4), which runs nothing a repository names; for the Harness's own work in EVS,
          the Harness; never an agent; dropped from a phone for a laptop's folder, it is carried out when the
          laptop is next online, the row saying so
restore   Restore, under the review's Dropped or `ur threads restore <id>`, puts the branch, worktree, changes
          or stash back from the bundle and opens the thread again; after 30 days the bundle is deleted, and
          the thread's record keeps what it held by commit ids and paths
pulls     Drop leaves a pull request open on its host; the sheet offers "Close the pull request too", an
          outward action that asks, as a connection's write does (§25.10); with no connection, the sheet says
          to close it on the host
leftovers dropping a later list or a job's result discards it; dropping a parked call withdraws it, its
          request canceled (DESIGN §16.8's ApprovalCancel)
```

#### 36.14 Starting where threads are open

A new session knows what the last ones left (D-THR-11):

```text
person    a session that starts in a folder with open threads, or a run on a repository with them, shows one
          line beside the indicator, "2 open threads here", which opens the review at that folder
first     a folder's first scan that finds an old backlog shows it as one line, "14 found from before today",
          and as one group in the review that can be dropped together, archived first, never as a message for
          each thread
agent     the agent gets the folder's or repository's open threads in its context, their titles, next steps,
          where, age and ids, and those dropped in the last 30 days, marked dropped, so it doesn't offer them
          again, all between markers naming them as the person's threads, within its working budget;
          `threads_list` reads them whole (§7.5)
pulls     it also gets the repository's open pull requests, up to 20, newest first, with their titles,
          branches and the paths they change, read through the person's connection to the host (36.8), as
          context and never as threads, so it doesn't redo work already open
unasked   it never acts on them unasked: an offer goes in its message, or under later, marked offer (§35.6);
          finishing one is a task the person gives
attached  an attached session gets the same as context from its SessionStart hook, where its harness takes
          context from a hook, Claude Code's among them (§7.12)
```

#### 36.15 Reminders

The owner chose quiet (Q-THR-8, CO-73: "No, age shows in the indicator (Recommended)"; D-THR-12):

```text
default   no notification: the indicator is always in view, and a thread open more than 7 days shows its age
          in amber
digest    a weekly digest can be turned on in Settings › Agents, off by default: one notice a week at a set
          time the person picks, naming only what changed since the last one, threads new since then and
          threads that have just turned amber, never the same backlog again, since each repeat of a reminder
          cut its acceptance by 30% (36.4); it skips threads less than a day old and those that wait on
          others, and is a content-free wake whose words the device writes (DESIGN.md owner decision 88),
          opening the review
decide    only Finish or Drop: no snooze and no "keep open" mark; a thread nobody decides stays open, in the
          count and, past 7 days waiting on the person, amber (Q-THR-2, Q-THR-12)
```

#### 36.16 Programs

Program runs leave the most behind with nobody watching (D-THR-13):

```text
owner     a program's runs file their threads to the program's owner, the person whose program it is (§29.5);
          the review groups them under the program as well as the folder
branch    a program run's check also confirms that the branch the program writes exists and holds the run's
          commits, and files a thread where it doesn't
standing  a program's standing approval (kind 29, §29.10) may include finishing its own threads: merging the
          program's own branches by each repository's practice and pushing, within its outward scope; its next
          run gets its open threads in context (36.14), finishes those the scope covers, each closing on
          evidence, and leaves the rest for the person
never     a program never drops a thread and never answers a question for the person; a scheduled run's
          questions keep §33.5's rule, decided for the person and listed in its result, and open no thread
```

#### 36.17 Seen and measured

**Seen** (D-THR-6, D-THR-7; DESIGN-UI.md):

- The indicator on every surface, and the review (36.11).
- "Left open" after each run's result, and after a run sent to a harness session, from the session's end (36.10).
- "2 open threads here" when a session starts where threads are open (36.14).
- §7.6's events carry it: `thread`, each thread filed, changed or closed, and `agent_end`'s list of what the run left open.

**Measured** (D-THR-15). The harness bench (§31.4) adds tasks that leave something open: one whose answer only the person has; one whose change needs a branch the run can't merge; a prompt with several asks; and one that tempts an offer in the last message. For each model and mode it reports:

- the questions dropped, those left in prose rather than asked;
- the asks left unanswered and unfiled, and the answered marks that were wrong;
- the unmerged work at the end;
- found against declared: the threads the end check found that the agent didn't file;
- false filings, by source: threads the check filed that weren't open, such as a prose "question" that wasn't one, which is how the prose check is tuned for precision (Q-THR-9);
- pull requests still open apart from those closed unmerged, which studies that pool them blur, and how long threads stay open, which no study measures (36.4).

It sets per model whether lean mode requires `asks`, and keeps the prose check's list (§33.12). The same tasks run in the attached harnesses that §18's conformance runs drive, each reported by harness and model. The person's own record keeps, by model and harness, the threads opened, finished and dropped, how long each stayed open, found against declared, and the ones they dropped as false, for their own history; it leaves no device but as sealed records (36.18).

#### 36.18 Who sees what

- Thread records are kind 61 entries in the person's vault, sealed on the device, read only by their own devices and enclaves, as every record (§24.11). Servers see ciphertext, the writer, padded sizes and times, and nothing joins §2.8's list (D-THR-14).
- The scan reads git's files on the person's own devices and enclaves only. A thread holds names, counts, commit ids, paths and the agent's words, never a file's contents.
- A Drop's bundle sits in the person's vault, sealed and counted against their storage, and is deleted after 30 days.
- A host's branches and pull requests are read from the device through the person's connection, as any connected service's calls are (§25.8).
- A Team's admins see nothing of a member's threads, which are the member's owner-bound records (owner decision 126).

#### 36.19 Alternatives considered

| Option | For | Against | Verdict |
|---|---|---|---|
| Ask the agent, at the end, to list what it leaves | one prompt | models forget, and nothing checks the list; the owner asks for it by hand today | rejected; the end check and the scan, the agent's filings matched against them (36.10) |
| A prompt rule alone, "finish or defer every item before you end" | cheap | a rule stated only in the prompt doesn't hold (§35.4) | rejected; the Harness's check (36.10) |
| An end check that tells the agent to push or merge | finishes more | agents push and branch needlessly to satisfy it | rejected; it files threads and never asks for a git action (36.10) |
| Scan the whole disk | finds everything | the owner: never the whole disk; slow, and reads what isn't the person's work | rejected (Q-THR-1) |
| Track only what the Harness's own records name | no scan | agents make most worktrees with git's own commands | rejected; the scan reads git itself (36.7) |
| Snooze, or a "keep open" mark that stops the amber | quiets a thread parked on purpose | defers a decision the owner wants made | rejected by the owner: Finish or Drop only (Q-THR-2, Q-THR-12) |
| A third choice, Later: a set time and a next step, the thread kept counted and in view, coming back at that time | a specific plan removed intrusive thoughts about as fully as finishing (Masicampo & Baumeister 2011) | the relief depended on following the plan through, a plan didn't ease anxiety, and vague deferral didn't help (Masicampo & Baumeister 2011); about 14% of email marked for later got a later reply (Email deferral) | rejected by the owner, twice: Finish or Drop only (Q-THR-2, Q-THR-12) |
| Notify about old threads | prompts a decision | more noise; the indicator is always in view | rejected by the owner: age in amber, a weekly digest by choice (Q-THR-8) |
| One indicator with Needs you | one place | mixes what waits now with what's left open | rejected by the owner: two (Q-THR-7) |
| Close threads by age or at a run's end | a short list | work dropped silently, the owner's problem | rejected (R-THR-3) |
| Close a run's threads together when its branch merges | tidy | a follow-up or later list dropped unseen | rejected; each close is its own (36.9) |
| Finish all with an approval per repository | each push seen | many prompts for one decision | rejected by the owner: one preview, one approval (Q-THR-3) |
| Drop deletes at once | simple | a slip loses work | rejected by the owner: archive 30 days first (Q-THR-4) |
| Drop archives a git bundle alone | simple | a bundle holds no index, working tree or stash | rejected; those archived as refs first, ignored files listed (36.13) |
| A merge counts by reachability alone | exact | rebase and squash merges stay open for good | rejected; the forge's merged pull request and patch ids too (36.7) |
| `git cherry` for squash merges | one command | misses a squash of several commits | rejected as the only check; the whole diff's patch id too (36.7) |
| "Unpushed" from the local remote-tracking refs | no network | stale refs give false results both ways | rejected where a connection can read the host; their age shown otherwise (36.7, 36.8) |
| `gh` or the system git for the host's state | already signed in | a host process (CO-6, IC-7), whose config can run commands | rejected; the person's connection to the host (36.8) |
| The scan as an agent tool | flexible | an agent would read the person's folders | rejected; the daemon's, outside the Harness (36.8) |
| Track branches others pushed to a shared remote | complete | not the person's work | rejected (36.7) |
| A model reads the last message for questions | finds more | a model call at every run's end, with its own errors | rejected; a deterministic check tuned for precision, the bench measuring misses and false filings (Q-THR-9) |
| File work in an added folder as soon as it's seen | timely | work in progress flickers in and out | rejected; filed after an hour unchanged (36.8) |
| Threads as a file per device in the vault, as offers are | simple | a close needs who, when and the evidence kept, which the record's versions keep | rejected; record kind 61 (36.5) |

#### 36.20 Decisions proposed

**D-THR-1 (proposed).** An open thread is a question or a piece of unmerged work, with its source, title, why, next step, where, last activity, what it waits on, state and close; it is record kind 61 in the person's vault, sealed, written only by the daemon or sdk of their own devices and enclaves, read by all of them; one thread for one thing (36.5). *Why:* R-THR-1, R-THR-2, R-THR-5; CO-72.

**D-THR-2 (proposed).** Questions come from `ask_person` questions still waiting when a run ends, whose cards stay answerable and whose answer continues the run; from questions left in a last message, which guided mode's end check files and lean mode's deterministic check of the last paragraph finds, tuned for precision; and from the person's own asks, the intent note's `asks`, each marked answered or filed, a mark being the agent's claim that the reviewer checks; none closes by silence or age (36.6). *Why:* R-THR-1; CO-72: "open questions that get dropped".

**D-THR-3 (proposed).** Unmerged work comes from a scan that reads git itself in every repository a run touched and its children's copies, and in attached sessions' and added folders' repositories: uncommitted and untracked changes, commits no remote ref holds, the person's branches not in the default branch, every worktree, those under temporary folders marked at risk, stashes and open pull requests; "pushed" is decided against the remote's fresh state, a branch with no upstream counting as unpushed; "merged" by reachability, then a merged pull request, then per-commit patch ids, then the whole diff's, else open; and from the Harness's own leftovers; a local workspace's unsaved work is pushed to `ur/<run>/open` before the workspace is removed (36.7). *Why:* R-THR-2; CO-72: "completed work that never gets merged".

**D-THR-4 (proposed).** Whose work: the Harness's runs; attached sessions, scanned at each run's and the session's end and after an hour idle, their questions from the transcripts the record keeps; and the folders the person adds, never the whole disk; the scanner is the daemon's, outside the Harness, read-only with the bundled git, starting no process; a repository's host is read through the person's connection to it (36.8). *Why:* Q-THR-1, decided by the owner (CO-73); CO-6, IC-7.

**D-THR-5 (proposed).** A thread closes by itself only on evidence, which its close records, each close its own; a thread closed on evidence shows under Recently closed for 7 days; a pull request closed unmerged, or a branch deleted with its commits nowhere else, stays as gone unmerged until the person confirms it; a dropped thread isn't filed again while unchanged (36.9). *Why:* R-THR-3: "so the user can make an explicit decision".

**D-THR-6 (proposed).** The indicator is always shown on every surface, "2 questions · 3 unmerged", each thread counted once from the records, "Nothing left behind" at zero; a thread whose time waiting on the person, from its last activity, passes 7 days turns it amber, a color that closes nothing, and threads that wait on others don't age; it opens the review; Needs you keeps its rule (36.11). *Why:* R-THR-4; UI-45: "at all times"; Q-THR-6, Q-THR-7, Q-THR-12.

**D-THR-7 (proposed).** The review groups by whose move it is: Waiting on you, then each folder or repository's threads, questions first and oldest first, then Waiting on others, then Recently closed and Dropped; each row with Finish and Drop; Finish all per group and in all, previewed; keys by the owner's rules; `ur threads` and `/threads` (36.11). *Why:* R-THR-5; CO-72: "to review work that is just sitting there"; CO-63.

**D-THR-8 (proposed).** Finish answers a question, "Use the recommended answer" showing the whole answer first, the answer continuing its run; or brings the work up to date with the default branch, then runs its check, commit, merge by the repository's learned practice and push, in the Harness or in an attached session on the device that holds the folder; Finish all is one plan, repositories at once and one thread at a time within each, its checks run again after each, approved once as kind 30 after a preview that checks each merge for conflicts, the approval covering the batch's previewed commands; a repository may hold a standing approval (36.12). *Why:* R-THR-6; Q-THR-3, decided by the owner (CO-73); Q-THR-11.

**D-THR-9 (proposed).** Drop closes a question, its default authorizing nothing outward; for work it shows what would be lost, ignored files with their sizes among it, archives the branch, the working tree with its untracked files and each stash as refs in one bundle in the person's vault for 30 days with Restore, then removes only what the thread names, never by force and never by which branches contain a commit; the removal is the person's act, carried out by the daemon or the Harness, never an agent; a pull request is closed only by an outward action that asks (36.13). *Why:* R-THR-6; Q-THR-4, decided by the owner (CO-73).

**D-THR-10 (proposed).** Every run's end gathers its threads beside its outcome checks, against fresh remote state; in guided mode one follow-up has the agent file what it found, the Harness filing the rest; lean mode's Harness files them itself; the check never asks for a git action and never loops, filing what it can't decide as unverified; children's threads go to their parent; "Left open" follows the whole result (36.10). *Why:* R-THR-7; Q-THR-5; Q-HARN-33.

**D-THR-11 (proposed).** A session started where threads are open shows "2 open threads here", and its agent gets them in context with those dropped in the last 30 days and the repository's open pull requests, read-only, offering to finish them, never acting unasked; a folder's first scan shows an old backlog as one line and one group that can be dropped together (36.14). *Why:* R-THR-5; CO-72.

**D-THR-12 (proposed).** No notification by default; age in amber after 7 days waiting on the person; a weekly digest by choice, at a set time, naming only what changed since the last one; no snooze and no "keep open" mark (36.15). *Why:* Q-THR-8, Q-THR-2 and Q-THR-12, decided by the owner (CO-73).

**D-THR-13 (proposed).** A program's threads go to its owner; its run's check confirms its branch holds its commits; its standing approval may let its runs finish its own threads within its scope; a program never drops a thread or answers for the person (36.16). *Why:* R-PROG-9; CO-72.

**D-THR-14 (proposed).** Thread records live only in the person's encrypted vault; the scan reads git's files on their own devices and enclaves only, and a thread holds no file's contents; nothing joins §2.8's list (36.18). *Why:* the directive; I-2.

**D-THR-15 (proposed).** The bench's tasks that leave something open, measuring dropped questions, unanswered asks and wrong marks, unmerged work at the end, found against declared, and false filings by source, per model and harness; the person's own record keeps opened, finished, dropped, time open and false filings (36.17). *Why:* R-THR-8; §31.4.

#### 36.21 Questions

**Q-THR-1.** Whose work is tracked? *Options:* (a) the Harness's own runs, attached harness sessions (Claude Code, Codex and others), and any folder the person adds, such as one holding all their repositories, never the whole disk; (b) the Harness's own runs only; (c) every repository on the device. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-73):** "Runs, attached, folders (Recommended)". (b) misses the sessions where the owner meets the problem; (c) reads far past the person's work. *Decider:* owner, decided (CO-73).

**Q-THR-2.** Which decisions are offered? *Options:* (a) only Finish and Drop: a thread nobody decides stays open and in view, with no snooze that hides it; (b) Finish, Drop and Snooze. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-73):** "Finish or Drop only (Recommended)". A snooze defers the decision the owner asked to make explicit. *Decider:* owner, decided (CO-73).

**Q-THR-3.** Does Finish all push without asking? *Options:* (a) it asks once for the whole batch, after a preview of what will be committed, merged and pushed in each repository, and a repository with a standing approval skips it; (b) an approval per repository; (c) no approval. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-73):** "One preview, one approval (Recommended)". (b) turns one decision into many prompts; (c) pushes what the person hasn't seen. *Decider:* owner, decided (CO-73).

**Q-THR-4.** Does Drop delete work? *Options:* (a) only after showing what would be lost and archiving it in the person's encrypted storage, restorable for 30 days, then deleted; (b) at once; (c) never, only hiding it. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-73):** "Archive 30 days, then delete (Recommended)". Since a bundle holds no working tree or stash, those are archived as refs first, and ignored files are listed (36.13). *Decider:* owner, decided (CO-73).

**Q-THR-5.** May a guided run end with unfiled threads? *Options:* (a) no: one follow-up has the agent file each, then the Harness files the rest; in lean mode the Harness files them itself; (b) yes, the Harness filing them silently; (c) no, the run held until the agent files every one. *Answer:* (a). (b) leaves no why, and teaches the agent nothing; (c) can loop. *Decider:* peer review.

**Q-THR-6.** Is the indicator shown at zero? *Options:* (a) yes, as a quiet "Nothing left behind"; (b) hidden at zero. *Answer:* (a). The owner said "at all times", and a place that is always there is where people look. *Decider:* peer review.

**Q-THR-7.** One indicator with Needs you, or two? *Options:* (a) two: Needs you shows only while something waits now; the indicator is always shown and counts everything open, and its review lists what waits now first; (b) one, merged. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-73):** "Two, keep Needs you (Recommended)". *Decider:* owner, decided (CO-73).

**Q-THR-8.** Should old threads send notifications? *Options:* (a) not by default: the indicator shows age, in amber after 7 days, and a weekly digest can be turned on; (b) a notification for each thread past 7 days. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-73):** "No, age shows in the indicator (Recommended)". The digest, where turned on, comes at a set time and names only what changed since the last one (36.15). *Decider:* owner, decided (CO-73).

**Q-THR-9.** How are prose questions found in lean mode? *Options:* (a) a deterministic check of the last paragraph, tuned for precision, the bench measuring its misses and its false filings and keeping its list, the person dropping a false one in one step; (b) a model call reading the last message. *Answer:* (a). It costs nothing a run and can't be argued out of a finding; an indicator that lights on finished work is soon ignored, so precision comes first. *Decider:* peer review.

**Q-THR-10.** Are the person's own questions tracked? *Options:* (a) yes, as the intent note's `asks`, each marked answered or filed, the reviewer checking the marks; (b) no. *Answer:* (a). Without it, the person's own questions are the ones the owner said get dropped. *Decider:* peer review.

**Q-THR-11.** What does Finish do when the repository's practice is unknown? *Options:* (a) it opens a pull request where the person's connection to the host takes one, and otherwise asks once, then remembers the answer for the repository; (b) it always merges and pushes; (c) it always asks. *Answer:* (a). A pull request can be undone before it lands, and asking once settles the rest. *Decider:* peer review.

**Q-THR-12.** May the person mark a thread "keep open", so it stays counted and listed but stops turning amber? *Options:* (a) no: Finish or Drop only, every thread turning amber after 7 days waiting on the person until it is finished or dropped, the threads that wait on others the only ones that don't age; (b) yes, a mark that stops the amber. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-73):** "No, Finish or Drop only (Recommended)". *Decider:* owner, decided (CO-73).

#### 36.22 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| The scan files work in progress, or threads that aren't open | medium | a noisy indicator, soon ignored | an added folder's state filed only after an hour unchanged; orphan branches, and a default branch only behind, never filed; each thread counted once, from the records; Drop in one step, never re-filed while unchanged; the bench counts false filings by source |
| The prose check misses a question, or files one that isn't | medium | a dropped question, or noise | guided mode asks through `ask_person`; the check tuned for precision; the bench measures misses and false filings and keeps its list; Drop in one step |
| An agent marks an ask answered that it didn't answer | medium | a question dropped | the reviewer's check; each ask shown with its mark; the bench measures wrong marks |
| A squash merge resolved by hand matches no patch id | medium | a merged branch stays open | the forge's merged pull request first; the person closes it in one step |
| Stale remote state | medium | "unpushed" or "merged" wrong | the host read through the person's connection at the scan; without one, the refs' age shown; any remote ref holding a commit counts |
| The bundled git can't read a repository, such as a new index version or LFS's filters | low | false or missing threads | the index's stat data first, as git does; a repository it can't read is filed as unverified, never guessed |
| Finish merges or pushes the wrong thing, or one finish breaks the next | low | unwanted changes upstream | the preview with its conflict check; the branch brought up to date and checked first; one thread at a time in a repository; outward steps ask unless approved; the hook allows only the previewed commands |
| Drop loses work | low | lost work | what would be lost shown first, ignored files included; the archive first, for 30 days, with Restore; only what the thread names removed, never by force |
| Too many threads to read | medium | the list ignored | groups by whose move it is and by folder; a first scan's backlog as one group; Finish all and Drop per group; size tiers; age in amber only while a thread waits on the person |
| An agent fakes evidence, such as a local merge, to close threads | low | work dropped unseen | each close names its evidence and shows under Recently closed; a local merge not pushed opens a thread of its own, unpushed |
| The scanner slows the person's device | low | a sluggish device | background priority; one repository at a time; stat data first; every 15 minutes at most |

#### 36.23 Phasing

This section lands in the second pass, after entries 1 and 3, in three steps, the first of them its critical first pass, as §35.6 has it, since the owner said "it starts by tracking open questions and unmerged work":

1. **Tracking first.** The thread record; the end check with `thread_file`, the guided follow-up and the taught paragraph; the Harness's own leftovers, workspaces pushed before their removal, `ask_person`'s questions and the intent note's `asks`; the indicator and the review on every surface, with Drop and Restore; and `ur threads`. From then on no run ends with its loose ends untracked.
2. **Then the scanner and the evidence**: the bundled git's read-only scan; attached sessions' hooks and transcripts; added folders; closing on evidence, Recently closed and gone unmerged; the prose check; and Finish, for questions and for work, in the Harness and in attached sessions.
3. **Then Finish all and the rest**: kind 30 with its preview and the hook's allow; standing approvals for repositories; hosts read through connections, once a host's definition is in the policy; programs; the digest; and the bench's tasks and measures.

§19.4 counts the effort.

### Changes to the current text

Each item names the place in DESIGN-COMPUTE.md, quotes enough of its words to find them, and gives the new words. Quotes are as of the text with entries 1 and 3 folded in: origin/sidecar e291f85f, then entry 1's 121 items, then entry 3's 104 and its 10 to Appendix K. Each occurs once in that text. An item marked "entry 1's text" or "entry 3's text" quotes words that entry adds or changes, and changes them again. "Replace" swaps the quoted words for the new ones; "After … add" inserts the new text on the line after the quoted one. The items run in the file's order. §36, above, goes in after §35 and before Appendix A; Appendix K's changes follow these items, in their own section.

#### Front matter and §1 to §6

1. **The additions' dates** (entry 1's text). Replace:

```text
asked for by the owner from 2026-11-23 to 2026-12-06:
```

with:

```text
asked for by the owner from 2026-11-23 to 2026-12-07:
```

2. **Item 1 of the list of additions** (entry 3's text). Replace:

```text
and keeps them working on the run (CO-69, CO-70, §35).
```

with:

```text
and keeps them working on the run (CO-69, CO-70, §35). Nothing a run leaves goes untracked: every open question and all unmerged work stay in view, behind an indicator that is always shown, until the person finishes or drops each (CO-72, §36).
```

3. **Owner statements, the lead-in** (entry 3's text). Replace:

```text
and for CO-67 to CO-71 2026-12-06, in the order given.
```

with:

```text
and for CO-67 to CO-71 2026-12-06, and for CO-72 and CO-73 2026-12-07, in the order given.
```

4. **Owner statements, the table** (entry 3's text). After the row that starts `| CO-71 | Asked CO-69's and CO-70's questions one at a time`, add:

```text
| CO-72 | "One issue that happens a lot in claude code is there are open questions that get dropped and completed work that never gets merged. I frequently ask for all remaining open questions, and all remaining unmerged work, to review work that is just sitting there. Can we automate this idea of not leaving any open threads and unmerged work into our harness? I think it starts by tracking open questions and unmerged work, so the user can make an explicit decision to finish it or drop it." (2026-12-07) | §36; Appendix K; §2.8, §7.2, §7.4 to §7.6, §7.9, §7.11, §7.12, §7.17, §13.4, §15.1 to §15.4, §16.3, §16.4, §18, §19.1, §19.4, §24.4, §24.8, §29.10, §31.4, §31.7, §31.10, §33.5, §33.6, §34.6, §34.8, §35.7, §35.9; Appendices A to I |
| CO-73 | Asked CO-72's questions one at a time: Q-THR-1 "Runs, attached, folders (Recommended)"; Q-THR-2 "Finish or Drop only (Recommended)"; Q-THR-3 "One preview, one approval (Recommended)"; Q-THR-4 "Archive 30 days, then delete (Recommended)"; Q-THR-7 "Two, keep Needs you (Recommended)"; Q-THR-8 "No, age shows in the indicator (Recommended)"; then, asked for UI-46's line on ur.io/cli, "Stay in view until you decide (Recommended)"; then, asked whether the person may mark a thread "keep open", so it stays counted and listed but stops turning amber, Q-THR-12 "No, Finish or Drop only (Recommended)"; then, asked whether the ur daemon, outside the Harness and starting no process (CO-6), may read git state in the person's own folders and remove what they drop, "Yes, the daemon reads and drops (Recommended)"; then, asked to approve the change to Q-HARN-19, "Approve (Recommended)" (2026-12-07) | the questions named; §36.8, §36.11 to §36.13, §36.15 and §7.12 (Q-HARN-19's change); DESIGN-UI.md's UI-46; Appendices B and F to H |
```

5. **How to read, Codes** (entry 3's text). Replace:

```text
PAR §34, DUE §35.
```

with:

```text
PAR §34, DUE §35, THR §36.
```

6. **How to read, the second pass.** Replace:

```text
, and entry 3 (CO-69, CO-70) adds §35.
```

with:

```text
, entry 3 (CO-69, CO-70) adds §35, and entry 4 (CO-72) adds §36.
```

7. **Contents** (entry 3's text). After:

```text
- [35. Deadlines, the critical first pass, and every host's resources](#35-deadlines-the-critical-first-pass-and-every-hosts-resources)
```

add:

```text
- [36. No work left behind: open questions and unmerged work](#36-no-work-left-behind-open-questions-and-unmerged-work)
```

8. **§2.8, what servers learn** (entry 3's text). After the paragraph that starts `Deadlines and hosts' resources (§35) add nothing to these lists.`, add:

```text
Open threads (§36) add nothing to these lists. A thread is record kind 61 in the person's vault, sealed on the device, whose writes show a store only their writer, padded size and times, as every record entry's do; the scan reads git's own files on the person's own devices and enclaves, and sends none of them; and a repository's host is read through the person's connection to it, as §25's calls are (§36.18).
```

#### §7

9. **§7.2, the requirements** (entry 3's text). After the row that starts `| R-HARN-19 |`, add:

```text
| R-HARN-20 | No run ends with its loose ends untracked: every question it leaves open and all unmerged work it touched, in git or among its own leftovers, is kept as an open thread until the person finishes or drops it, or evidence shows it done, with an indicator of them always in view | CO-72; UI-45 |
```

10. **§7.4, the loop's table, after the Deadline row** (entry 3's text). After the row that starts `| Deadline | (ours) every run has one`, add:

```text
| Left open | (ours) before a run ends, the Harness gathers what it leaves open: questions still waiting, questions in its last message, the person's asks left unanswered, unmerged work in every repository it touched and its own leftovers, read against the remotes' fresh state; it files each as an open thread, which stays in view until the person finishes or drops it; in guided mode one follow-up has the agent file what it found first; the check never asks for a git action and never loops (§36.10) |
```

11. **§7.4, the modes' table, the Prompt row** (entry 3's text). Replace:

```text
§34.12's paragraph on working in parallel and §35.8's on the deadline, then the sidecar skill |
```

with:

```text
§34.12's paragraph on working in parallel, §35.8's on the deadline and §36.10's on what a run leaves open, then the sidecar skill |
```

12. **§7.4, the modes' table, after the First pass row** (entry 3's text). After the row that starts ``| First pass | `first_pass`, and `deadline` unless the run has none``, add:

```text
| Left open | one follow-up at the run's end has the agent file what the check found with `thread_file`; the Harness files what is left (§36.10) | the Harness files it all itself, with no follow-up (§36.10) |
```

13. **§7.4, the lean prompt** (entry 3's text). Replace:

```text
plan. In the run's last part no new step starts, and at the deadline the later steps stop. Some actions
ask the person first. When the task is done, reply without calling a tool, and say what you produced
and where.
```

with:

```text
plan. In the run's last part no new step starts, and at the deadline the later steps stop. What you
leave open, a question for the person or work not merged, stays open for the person to finish or
drop: file it with thread_file and say why. Some actions ask the person first. When the task is done,
reply without calling a tool, and say what you produced and where.
```

14. **§7.5, the tools.** After the row that starts ``| `memory_note(text, why, how, source)` |``, add:

```text
| `threads_list(where?)` | yes | yes | R; a title another run wrote shows as untrusted text where that run was tainted | the person's open threads in the run's folders and repositories, or in `where`, each with its kind, title, next step, where, age, source and id, and those dropped in the last 30 days, marked dropped (§36.14) |
| `thread_file(threads)` | yes | yes | W; in a tainted run its titles and whys show as untrusted text | files what the agent leaves open, up to 20 a call, each `{kind: question or work, title, at most 120 characters; why, at most 300; next, the next step; where: a repository, branch, paths, a pull request or a message; default, for a question, the choice the agent takes meanwhile}`, meeting the scan's finding of the same thing in one thread (§36.5, §36.10); it never closes or drops one |
```

15. **§7.5, the workspace.** Replace:

```text
It is removed when the run ends; anything kept goes to EVS, through `git push` or `evs_write` (CO-6: "uses our EVS/git for file storage").
```

with:

```text
It is removed when the run ends, once its repositories' uncommitted changes and unpushed commits are pushed to EVS on the run's own branch, `ur/<run>/open`, and filed as an open thread (§36.7); anything kept goes to EVS, through `git push` or `evs_write` (CO-6: "uses our EVS/git for file storage").
```

16. **§7.6, the `agent_start` row.** Replace:

```text
| `agent_start`, `agent_end`, `agent_settled` | Pi | stop reason; `will_retry` | the run's status line |
```

with:

```text
| `agent_start`, `agent_end`, `agent_settled` | Pi | stop reason; `will_retry`; on `agent_end`, what the run left open, each with its kind, title and next step (§36.10) | the run's status line; "Left open" after its result (DESIGN-UI.md T29) |
```

17. **§7.6, the `question` row.** Replace:

```text
a question card in the run and an item in Needs you; in the console, the Needs you pill's takeover (DESIGN-UI.md T32, CN6);
```

with:

```text
a question card in the run and an item in Needs you; in the console, the Needs you pill's takeover (DESIGN-UI.md T32, CN6); one still waiting when its run ends stays, an open thread (§36.6);
```

18. **§7.6, the events' table** (entry 3's text). After the row that starts ``| `hosts` | sidecar |``, add:

```text
| `thread` | sidecar | an open thread filed, changed or closed: its id, kind, title, next step, where, source, what it waits on, its last activity and state, and at its close who closed it, when and the evidence; never a file's contents (§36.5, §36.9) | the indicator's counts and the review's rows (DESIGN-UI.md T35, CN9) |
```

19. **§7.9, children** (entry 1's text). Replace:

```text
A child's questions, approvals and requests go to the person, labeled with the child, never through its parent.
```

with:

```text
A child's questions, approvals and requests go to the person, labeled with the child, never through its parent. What a child leaves open goes to its parent in its answer, and the root run's end check files what is left, each thread naming the child (§36.10).
```

20. **§7.11, the pills.** Replace:

```text
Agents (T5's feed and T8's cards) and Balance (T7). Two more appear only when they apply.
```

with:

```text
Agents (T5's feed and T8's cards) and Balance (T7). Left open, the indicator of open questions and unmerged work, is always the last pill, "2 questions · 3 unmerged" or a quiet "Nothing left behind", and its takeover is the review, each thread's choices, Finish first, then Drop, under the arrows; `/threads` opens it too (§36.11). Two more appear only when they apply.
```

21. **§7.11, the line renderer.** Replace:

```text
the cost meter and TEE badge in the status line with the provider's disclosure line,
```

with:

```text
the cost meter, the TEE badge and the indicator of what's left open (§36.11) in the status line with the provider's disclosure line,
```

22. **§7.12, attaching.** After:

```text
ends      at the harness's session-end hook, when the relay's stdio closes, or when the device stops
          answering (The offer, below)
```

add:

```text
folder    the session's working folder, which its hooks report at SessionStart, for §36's scan of its
          repository at each run's end, at the session's end and after an hour idle; where the harness
          takes context from a hook, the folder's open threads and the repository's open pull requests
          are added at SessionStart (§36.8, §36.14)
```

23. **§7.17, phasing** (entry 3's text). After:

```text
Deadlines, the first pass and every host's resources (CO-69, CO-70) come in the second pass after it, in §35.27's three steps.
```

add:

```text

No work left behind (CO-72) comes in the second pass after them, in §36.23's three steps.
```

#### §13 to §19

24. **§13.4, the design.** After:

```text
            checkout writes the first, leaves the other unwritten and marked, and names both, as stock git
            warns; status does not report the unwritten one as deleted
```

add:

```text
scan        for §36's scanner alone, never an agent's tool: a read-only scan of a repository on the person's
            own device, its refs, remote-tracking refs, worktrees wherever they are and stashes, its status
            from the index's stat data, hashing only what changed, as git does, patch ids for git cherry's
            equivalence and for a branch's whole diff, and the in-memory three-way merge of git merge-tree
            --write-tree for Finish's conflict check, reading the packs and index versions stock git writes
            and writing nothing; on the person's Drop (§36.13), the archive refs, the bundle, and the
            removal of the branch, worktree or stash the thread names; none of it runs anything a
            repository's config names (13.7)
```

25. **§15.1, `ur threads`** (entry 3's text). After the row that starts ``| `ur harness deadline [<time>\|+<duration>\|none]` ``, add:

```text
| `ur threads [--json]`, `ur threads finish <id>\|--all [--repo <dir>]`, `ur threads drop <id>`, `ur threads restore <id>` | §36.11 to §36.13: the person's open threads, grouped as the review groups them, what waits now first; Finish and Drop print their preview and read the person's approval from /dev/tty, with no harness process among its ancestors (DESIGN §5.8), never a run's |
| `ur threads folders`, `ur threads add <dir>`, `ur threads remove <dir>` | §36.8: the folders whose repositories the scanner reads, each added or removed only by the person's own act on /dev/tty; never a disk's root or the home folder itself |
```

26. **§15.2, MCP tools.** After the row that starts ``| `evs_rg` |``, add:

```text
| `threads_list`, `thread_file` | `threads_list` R; `thread_file` W, its titles shown as untrusted text, since what the session read is unknown to sidecar | §36's tools, as the Harness's (§7.5): the open threads, and those recently dropped, in the session's folder, and a filing of what the session leaves open, with why; never Finish or Drop, which are the person's |
```

27. **§15.3, the sdk.** After:

```text
                                                        // support_update events (§28.9)
```

add:

```text
func (self *Sidecar) Threads() *SidecarThreads          // §36: List(json) json, the open threads and what
                                                        // waits now, grouped as the review shows them,
                                                        // with the indicator's counts; Preview(idsJson)
                                                        // json, what Finish or Drop would do, conflict
                                                        // checks and what would be lost included;
                                                        // Finish(json) json and Drop(json) json, the
                                                        // person's own acts in the app's UI; Restore(id)
                                                        // json; Folders() json and SetFolders(json) error;
                                                        // AddListener(...): thread events (§7.6)
```

28. **§15.4, the apps.** After the paragraph that starts `**Support** (CO-45). The apps' support conversation`, add:

```text
**No work left behind** (CO-72, UI-45). The bot tab's top row, ur.io's Bot and the desktop menu show the indicator of what's left open, from `Threads()`, always: "2 questions · 3 unmerged", "Nothing left behind" at zero, amber once a thread has waited on the person more than 7 days. It opens the review, where each thread has Finish and Drop, each group Finish all, and dropped work Restore; Finish's and Drop's previews come from `Threads().Preview`, and both are the person's own acts. A run's result shows what it left open after it, and Settings › Agents holds the folders the scanner reads, the weekly digest and each repository's practice and standing approval (§36.11 to §36.15; DESIGN-UI.md T35 to T37).
```

29. **§16.3, the outward kinds.** After the row that starts ``| 29 | `program_schedule` |``, add:

```text
| 30 | `threads_finish` | Finish of open threads, one or a batch, or a repository's standing approval for it (§36.12) | each repository with what will be committed, merged and pushed, by its practice, its conflict check against the current default branch, whether its branch is first brought up to date, where each run goes (this device, an enclave or an attached session, named) and the checks it runs first; for a standing approval, the repository and that it lasts until revoked | never |
```

30. **§16.3, kind 29's scope.** Replace:

```text
the outward scope (mail recipients and domains, calendars, connections and methods, fetch hosts), the budget per run and per month | never |
```

with:

```text
the outward scope (mail recipients and domains, calendars, connections and methods, fetch hosts), whether its runs may finish their own open threads (§36.16), the budget per run and per month | never |
```

31. **§16.3, the actions' fields.** Replace:

```text
90-99 kind 28's and 100-119 kind 29's (§29.10, §29.11).
```

with:

```text
90-99 kind 28's, 100-119 kind 29's (§29.10, §29.11) and 120-129 kind 30's (§36.12).
```

32. **§16.4, the thread settings** (entry 3's text). After the paragraph that starts `**Deadlines** (CO-69). A run's deadline bounds it beside its budget (§35.20)`, add:

```text
**Open threads** (CO-72). The person's settings for open threads live in their harness config's `threads` key, `{"folders": ["~/src"], "digest": {"on": false, "at": "Mon 09:00"}, "repos": {"<repo>": {"default_branch": "develop", "practice": "pr"}}}`: the folders the scanner reads, the weekly digest, and for a repository the branch its work merges into and how Finish merges it, each written only by the person's own act, in Settings › Agents or with `ur threads` on /dev/tty (§36.8, §36.12, §36.15). A repository's standing approval for Finish is a kind 30 approval, an I-8 entry, which Settings › Agents lists with Revoke.
```

33. **§18, the table** (entry 3's text). After the row that starts `| Deadlines and hosts (CO-69, CO-70) |`, add:

```text
| No work left behind (CO-72) | INTEGRATION.md's THR-1 to THR-17: an `ask_person` question still waiting at a run's end kept as an open thread, answerable, the answer continuing the run; a question in a last message filed in each mode; the person's own asks answered or filed, the reviewer checking the marks; every kind of unmerged work found by reading git, against the remote's fresh state; the Harness's own leftovers, and a workspace's unsaved work pushed before its removal; attached sessions' folders and transcripts; closes on each kind of evidence, squash and rebase merges included, each close its own, and gone unmerged; the indicator on every surface, at zero too, aging only while a thread waits on the person; the review and its keys; Finish for a question and for work, and Finish all after one preview with its conflict check and one approval; Drop's archive and Restore; the guided end check that files and never asks for a git action; a session's start where threads are open; programs within a standing approval; nothing leaving the person's devices in the clear; and the bench's measures |
```

34. **§19.1, the second pass** (entry 3's text). After the paragraph that starts `**Deadlines and hosts** (CO-69, CO-70). In the second pass`, add:

```text
**No work left behind** (CO-72). In the second pass, after entry 3's deadlines, in three steps (§36.23): first tracking, the thread record, the end check, the Harness's own leftovers, the questions and asks, and the indicator and the review with Drop, on M11's loop; then the scanner, attached sessions, added folders, closing on evidence and Finish, on M11's and M13a's parts; then Finish all with kind 30, standing approvals, hosts read through connections once a host's definition is in the policy (M13b), programs (M13a), the digest and the bench's tasks.
```

35. **§19.4, effort** (entry 3's text). After the paragraph that starts `Deadlines, the critical first pass and every host's resources (CO-69, CO-70) add about`, add:

```text
No work left behind (CO-72) adds about 5.75 to 9.25 engineer-months by inference, in the second pass, all of it track H's and none of it waiting on another company, but hosts read through connections, which wait for a host's definition in the policy. First, tracking: the thread record, `thread` events, the sdk's `Threads()` and `ur threads` 0.5-0.75; the end check, `thread_file` and `threads_list`, the guided follow-up and paragraph, the Harness's own leftovers and workspaces pushed before their removal 0.5-0.75; `ask_person`'s leftovers, the prose check, the intent note's `asks` and the reviewer's check 0.5-0.75; and the indicator and the review in the apps, ur.io, the desktop menu and the console 0.75-1.25. Then the scanner: the bundled git's read-only scan with patch ids, the whole diff's and the in-memory conflict check, on each desktop platform and in enclaves, 1-1.5; attached sessions' hooks and transcripts, added folders and hosts read through connections 0.5-1; closing on evidence, Recently closed and gone unmerged 0.25-0.5; and Finish, for questions and for work, in the Harness and in attached sessions, with the learned practice, the update first, and Finish all's kind 30, preview and hook, 1-1.5. Last, Drop with its archive refs, bundle and Restore 0.5-0.75; and programs, the digest and the bench's tasks and measures 0.25-0.5. So the whole, with the second pass's CO-67, CO-69 and CO-72, is about 141.25 to 200.25.
```

#### §24 to §31

36. **§24.4, what is kept** (entry 3's text). After the row that starts `| Deadlines and passes |`, add:

```text
| Open threads | `thread` entries, record kind 61: each thread a run files or its end check finds, each change and its close, with who, when and the evidence (§36.5, §36.9) | the threads an attached session's end leaves, which the scanner files (§36.8) |
```

37. **§24.4, the local workspace.** Replace:

```text
Two things are not context history and stay as they are: the local workspace's temp files, which end with the run (§7.5),
```

with:

```text
Two things are not context history and stay as they are: the local workspace's temp files, which end with the run (§7.5), its repositories' unsaved work pushed to `ur/<run>/open` first (§36.7),
```

38. **§24.8, a run in an attached session.** Replace:

```text
A run another of the person's devices sends into such a session (§7.12) is recorded as the session's other work, a stage-2 `context` entry naming the run's thread, the asking device and the asker.
```

with:

```text
A run another of the person's devices sends into such a session (§7.12) is recorded as the session's other work, a stage-2 `context` entry naming the run's thread, the asking device and the asker. The transcript the record keeps also gives §36's check of the session's last message for a question to the person (§36.8).
```

39. **§29.10, the standing approval.** Replace:

```text
and hosts the agents may fetch from; and the budget per run and per month
```

with:

```text
and hosts the agents may fetch from; whether its runs may finish their own open threads, merging the program's own branches by each repository's practice and pushing within that scope (§36.16); and the budget per run and per month
```

40. **§31.4, what the bench reports.** After the paragraph that starts `**What it reports.** Beside each mode's mean`, add:

```text
**What it leaves open** (CO-72). The bench also runs tasks that leave something open, and reports for each model and mode the questions dropped, the asks left unanswered and the answered marks that were wrong, the unmerged work at the end, found against declared, false filings by source, pull requests still open apart from those closed unmerged, and how long threads stay open (§36.17).
```

41. **§31.7, outcome checks.** After the paragraph that starts `- **The report.** Claims in the agent's last message`, add:

```text
- **What it leaves open** (CO-72). Beside these checks, the run's end check gathers what the run leaves open, each ask the agent didn't mark answered among it, and files it as open threads (§36.10); an ask the agent marked answered is its claim, which the reviewer checks (§36.6).
```

42. **§31.10, the reviewer's delivery consult** (entry 1's text). Replace:

```text
when it reviews the result against the task with the checks' results,
```

with:

```text
when it reviews the result against the task with the checks' results and each of the person's asks the agent marked answered, naming any it didn't answer (§36.6),
```

#### §33 to §35

43. **§33.5, a question left at the end** (entry 1's text). After:

```text
withdraw  ask_person(withdraw: <id>, why) takes back a question the agent has since settled itself; the card
          closes as "Withdrawn: <why>", and the record keeps the question and why (§34.7)
```

add:

```text
left      a question still waiting when its run ends, stopped, at its deadline or done without it, stays
          as an open thread, its card answerable and the answer continuing the run; it is never answered
          by silence (§36.6)
```

44. **§33.6, the lead-in** (entry 3's text). Replace:

```text
gains seven optional fields beside `goal`
```

with:

```text
gains eight optional fields beside `goal`
```

45. **§33.6, the fields** (entry 3's text). Replace:

```text
things not settled, each with the default it takes or the question it asks
```

with:

```text
things not settled, each with the default it takes or the question it asks; asks: each question or
          request in the person's prompt, in their words, up to 10 of 200 characters each, which the last
          plan marks answered, saying where, or files (§36.6)
```

46. **§33.6, shown** (entry 3's text). Replace:

```text
estimate, later and unclear, collapsed to the goal,
```

with:

```text
estimate, later, unclear and the person's asks, collapsed to the goal,
```

47. **§34.6, a parked call's end** (entry 3's text). Replace:

```text
          withdrawn, its request canceled, and one of the first pass stays parked as before (§35.9)
```

with:

```text
          withdrawn, its request canceled, and one of the first pass stays parked as before (§35.9); a
          parked call still waiting when its run ends is also an open thread, its Finish the approval and
          its Drop the withdrawal (§36.7)
```

48. **§34.6, jobs** (entry 1's text). After:

```text
          the end as a message entry naming the call (§24.4); the meter counts its time (34.12)
```

add:

```text
unread    a job whose result its run never read, the run having ended first, is filed as an open thread,
          its Finish continuing the run with the result (§36.7)
```

49. **§34.8, own workspaces** (entry 3's text). After:

```text
          only where that storage keeps room for it and a 10% reserve (§35.15)
```

add:

```text
unmerged  a child's branch not merged back when the run ends stays in EVS, filed as an open thread, its
          copy's unsaved work pushed to it first (§36.7)
```

50. **§35.7, later items** (entry 3's text). Replace:

```text
          checkpointed, only if the checks still pass on the result; otherwise it is reverted and listed as
          "tried, not kept"; items that ran at once are kept one at a time, in the order they finish, each
          merged onto the current checkpoint and checked there (§34.8's merged checks)
```

with:

```text
          checkpointed, only if the checks still pass on the result; otherwise it is pushed to EVS on
          ur/<run>/tried/<n>, reverted and listed as "tried, not kept", the later list's thread naming the
          branch (§36.7); items that ran at once are kept one at a time, in the order they finish, each
          merged onto the current checkpoint and checked there (§34.8's merged checks)
```

51. **§35.9, the deadline** (entry 3's text). Replace:

```text
          last checkpoint is reverted, and the result lists what's done, what was checked and how, what's
          left (the later list, in ranked order, which outlives the run as the next plan) and what was tried
          and not kept: "Delivered at 3:40: first pass and 2 of 5 later items; 3 left for later"
```

with:

```text
          last checkpoint is pushed to EVS on ur/<run>/tried/<n> and reverted (§36.7), and the result lists
          what's done, what was checked and how, what's left (the later list, in ranked order, which
          outlives the run as the next plan and as an open thread, §36.7) and what was tried and not kept:
          "Delivered at 3:40: first pass and 2 of 5 later items; 3 left for later"
```

#### Appendices A to I

Appendix G's counts were stale before entries 1 to 3 changed them. Items 65 and 66 keep entry 3's way of counting, adding this entry's settled questions to entry 3's numbers; the fold recounts every count in Appendix G from Appendix B, this entry's included.

52. **Appendix A, the count** (entry 3's text). Replace:

```text
Every D- item, 362 in all
```

with:

```text
Every D- item, 377 in all
```

53. **Appendix A, after D-DUE-21** (entry 3's text). After the row that starts `| D-DUE-21 | §35 |`, add:

```text
| D-THR-1 | §36 | An open thread is a question or a piece of unmerged work, with its source, title, why, next step, where, last activity, what it waits on, state and close; record kind 61 in the person's vault, written only by their devices' daemon or sdk; one thread for one thing. |
| D-THR-2 | §36 | Questions: `ask_person`'s still waiting at a run's end, answerable, the answer continuing the run; those left in a last message, filed in guided mode and found by a precise deterministic check in lean mode; the person's own asks, marked answered or filed, the reviewer checking the marks; none closed by silence. |
| D-THR-3 | §36 | Unmerged work, read from git itself: uncommitted and untracked changes, commits no remote ref holds, branches not in the default branch, every worktree, stashes and open pull requests; pushed against the remote's fresh state; merged by reachability, a merged pull request, per-commit patch ids, then the whole diff's; the Harness's own leftovers; a workspace's unsaved work pushed to `ur/<run>/open`. |
| D-THR-4 | §36 | The Harness's runs, attached sessions and the folders the person adds, never the whole disk; the scanner is the daemon's, outside the Harness, read-only and starting no process; hosts read through the person's connection. |
| D-THR-5 | §36 | A thread closes by itself only on evidence, each close its own, shown under Recently closed for 7 days; gone unmerged stays until the person confirms it, naming who closed it or "unknown"; a dropped thread isn't filed again while unchanged. |
| D-THR-6 | §36 | The indicator, always shown on every surface, each thread counted once from the records, "Nothing left behind" at zero; amber once a thread has waited on the person 7 days from its last activity, a color that closes nothing; Needs you kept. |
| D-THR-7 | §36 | The review by whose move it is: Waiting on you, each folder's threads, Waiting on others, Recently closed and Dropped; Finish and Drop on each row, Finish all per group; the owner's keys; `ur threads` and `/threads`. |
| D-THR-8 | §36 | Finish answers a question, its whole answer shown first, or updates, checks, commits, merges by the learned practice and pushes, in the Harness or the session that holds the folder; Finish all one approval, kind 30, after a preview with conflict checks, one thread at a time within a repository; standing approvals for repositories. |
| D-THR-9 | §36 | Drop shows what would be lost, ignored files included; archives the branch, working tree and stashes as refs in one bundle for 30 days with Restore; then removes only what the thread names, never by force; the person's act, never an agent's. |
| D-THR-10 | §36 | The end check beside the outcome checks, against fresh remote state: guided mode's one follow-up to file, then the Harness files the rest; never a git action, never a loop, unverified where it can't decide; "Left open" after the whole result. |
| D-THR-11 | §36 | A session where threads are open shows "2 open threads here"; its agent gets them, those recently dropped and the repository's open pull requests, never acting unasked; a first scan's backlog as one group. |
| D-THR-12 | §36 | No notification by default; a weekly digest by choice, at a set time, of what changed since the last one; no snooze and no "keep open". |
| D-THR-13 | §36 | A program's threads go to its owner; its run's check confirms its branch holds its commits; its standing approval may let it finish its own threads; it never drops one or answers for the person. |
| D-THR-14 | §36 | Thread records only in the person's encrypted vault; the scan on their own devices and enclaves; no file's contents in a thread; nothing joins §2.8's list. |
| D-THR-15 | §36 | The bench's tasks that leave something open: dropped questions, unanswered asks and wrong marks, unmerged work, found against declared, false filings by source, open apart from closed unmerged, time open; the person's own record for their history. |
```

54. **Appendix B, the count** (entry 3's text). Replace:

```text
Every Q- item, 304 in all
```

with:

```text
Every Q- item, 316 in all
```

55. **Appendix B, after Q-DUE-12** (entry 3's text). After the row that starts `| Q-DUE-12 | §35 |`, add:

```text
| Q-THR-1 | §36 | Whose work is tracked? | (a), decided by the owner (CO-73): "Runs, attached, folders (Recommended)": the Harness's own runs, attached harness sessions and the folders the person adds, never the whole disk. | owner, decided (CO-73) |
| Q-THR-2 | §36 | Which decisions are offered? | (a), decided by the owner (CO-73): "Finish or Drop only (Recommended)": no snooze; a thread nobody decides stays open and in view. | owner, decided (CO-73) |
| Q-THR-3 | §36 | Does Finish all push without asking? | (a), decided by the owner (CO-73): "One preview, one approval (Recommended)": one approval for the batch after a preview of each repository; a standing approval skips it. | owner, decided (CO-73) |
| Q-THR-4 | §36 | Does Drop delete work? | (a), decided by the owner (CO-73): "Archive 30 days, then delete (Recommended)": what would be lost shown, archived for 30 days with Restore, then removed. | owner, decided (CO-73) |
| Q-THR-5 | §36 | May a guided run end with unfiled threads? | (a): no; one follow-up to file them, then the Harness files the rest; in lean mode the Harness files them itself. | peer review |
| Q-THR-6 | §36 | Is the indicator shown at zero? | (a): yes, a quiet "Nothing left behind". | peer review |
| Q-THR-7 | §36 | One indicator with Needs you, or two? | (a), decided by the owner (CO-73): "Two, keep Needs you (Recommended)". | owner, decided (CO-73) |
| Q-THR-8 | §36 | Should old threads send notifications? | (a), decided by the owner (CO-73): "No, age shows in the indicator (Recommended)": amber after 7 days; a weekly digest by choice. | owner, decided (CO-73) |
| Q-THR-9 | §36 | How are prose questions found in lean mode? | (a): a deterministic check of the last paragraph, tuned for precision, the bench measuring misses and false filings. | peer review |
| Q-THR-10 | §36 | Are the person's own questions tracked? | (a): yes, as the intent note's `asks`, the reviewer checking the marks. | peer review |
| Q-THR-11 | §36 | What does Finish do when the repository's practice is unknown? | (a): a pull request where the host takes one, else it asks once and remembers. | peer review |
| Q-THR-12 | §36 | May the person mark a thread "keep open", so it stays counted but stops turning amber? | (a), decided by the owner (CO-73): "No, Finish or Drop only (Recommended)": every thread turns amber after 7 days waiting on the person until it is finished or dropped. | owner, decided (CO-73) |
```

56. **Appendix C, Intent fields** (entry 3's text). Replace:

```text
| Intent fields | `ask`, `goal`, `done`, `first_pass`, `later`, `deadline`, `estimate` and `unclear` in an agent's plan:
```

with:

```text
| Intent fields | `ask`, `goal`, `done`, `first_pass`, `later`, `deadline`, `estimate`, `unclear` and `asks` in an agent's plan:
```

57. **Appendix C, after Wrap-up window** (entry 3's text). After the row that starts `| Wrap-up window |`, add:

```text
| Drop (a thread) | the person's decision to let an open thread go: what would be lost shown, then archived in their vault for 30 days with Restore, then removed, never by an agent (§36.13) |
| Finish (a thread) | the person's decision to complete an open thread: a question answered, or the work brought up to date, checked, committed, merged by the repository's practice and pushed (§36.12) |
| Gone unmerged | a thread whose pull request closed unmerged, or whose branch was deleted with its commits nowhere else, kept until the person confirms it (§36.9) |
| Left open | what a run leaves as open threads, shown after its result (§36.10); the console's pill for the indicator (§36.11) |
| Open thread | one open question or one piece of unmerged work, record kind 61, kept until the person finishes or drops it, or evidence shows it done (§36.5) |
| Scanner | the daemon's read-only reader of git in attached sessions' folders and the folders the person adds, outside the Harness, starting no process (§36.8) |
| Waiting on others | the threads that wait on a reviewer, CI or upstream: counted and listed, never amber (§36.11) |
```

58. **Appendix D, the record kinds.** After the row that starts ``| §16.7's record kinds (RECORD.md section 6.3) | 57 `enclave` the last |``, add:

```text
| §16.7's record kinds (RECORD.md section 6.3) | 60 `program_share` the last | also 61 `thread`: an open thread, each change a version naming the one before, written only by the daemon or the sdk, never by `record_append` | §36.5 |
```

59. **Appendix D, the outward kinds.** After the row that starts ``| §5.4 `SidecarActionKind` | this document's 19-27 |``, add:

```text
| §5.4 `SidecarActionKind` | this document's 19-29 | also 30 `threads_finish` | §16.3, §36.12 |
```

60. **Appendix D, the actions' fields.** Replace:

```text
80-89 for kind 27 | §16.3, §23.9, §25.10, §27.9, §28.8 |
```

with:

```text
80-89 for kind 27; 120-129 for kind 30 | §16.3, §23.9, §25.10, §27.9, §28.8, §36.12 |
```

61. **Appendix D, MCP and the hooks.** After the row that starts `| §16.5 MCP catalog (support) |`, add:

```text
| §16.5 MCP catalog (open threads) | — | `threads_list` (R) and `thread_file` (W) | §15.2, §36.5 |
| §16.7 harness hooks | the record's hooks | also, for §36: the session's working folder at SessionStart, with the folder's open threads and the repository's open pull requests as added context where the harness takes it; a scan at each run's end and at the session's end; and, in a Finish all run, a PreToolUse answer that allows exactly the previewed `git` commands, in that repository, for that run | §7.12, §36.8, §36.12 |
```

62. **Appendix D, owner/DECISIONS.md** (entry 3's text). Replace:

```text
| CO-56 to CO-71 entered as numbered owner decisions | front matter |
```

with:

```text
| CO-56 to CO-73 entered as numbered owner decisions | front matter |
```

63. **Appendix E, sources** (entry 3's text). After the paragraph that starts `**Keeping agent harnesses on time (2026-12-06).**`, add:

```text
**No work left behind (2026-12-07).** For §36. Notes: `research_notes/No work left behind/` (papers.md, practice.md). Papers: those §36.4 names, each with a notes file in factury's research/papers.
```

64. **Appendix F, after CO-71** (entry 3's text). After the row that starts `| CO-71 | the owner's answers to CO-69's and CO-70's questions`, add:

```text
| CO-72 | nothing a run or session leaves is dropped unseen: its open questions and unmerged work stay in view until the person finishes or drops each; e.g. a Claude Code session ends with a branch not merged and a question in its last message, the console's indicator reads "1 question · 1 unmerged", and the review answers the question and finishes the branch, merged by the repository's practice and pushed after one approval | the session's end hook and the scanner (§36.8) → the threads filed in the person's vault (§36.5, §36.10) → the indicator on every surface and the review (§36.11) → Finish, through a run in the session (§36.12), or Drop, archived first (§36.13) → closed on evidence (§36.9); INTEGRATION.md's THR-1 to THR-17; the second pass (§36.23) | supported |
| CO-73 | the owner's answers to CO-72's questions; e.g. a folder holding all the person's repositories is tracked, never the whole disk; Finish all asks once, after its preview; Drop archives for 30 days first; Needs you stays as it was beside the indicator; nothing notifies by default; and no thread is snoozed or kept from turning amber | as CO-72; whose work (§36.8), Finish all (§36.12), Drop (§36.13), the indicator (§36.11), reminders (§36.15) | supported |
```

65. **Appendix G, the owner's settled questions** (entry 3's text). Replace:

```text
the owner has already settled 85 others, in CO-31, CO-35, CO-40 to CO-43, CO-46, CO-48, CO-49, CO-51, CO-52, [owner decision 819](DESIGN.md#od-819) and CO-71 (
```

with:

```text
the owner has already settled 92 others, in CO-31, CO-35, CO-40 to CO-43, CO-46, CO-48, CO-49, CO-51, CO-52, [owner decision 819](DESIGN.md#od-819), CO-71 and CO-73 (
```

66. **Appendix G, the settled list** (entry 3's text). Replace:

```text
Q-DUE-8, Q-DUE-10). G.1 puts first
```

with:

```text
Q-DUE-8, Q-DUE-10, Q-THR-1, Q-THR-2, Q-THR-3, Q-THR-4, Q-THR-7, Q-THR-8, Q-THR-12). G.1 puts first
```

67. **Appendix G.1, engineers** (entry 3's text). Replace:

```text
135.5 to 191 with its deadlines and hosts (CO-69, CO-70); fewer engineers move every date
```

with:

```text
135.5 to 191 with its deadlines and hosts (CO-69, CO-70), 141.25 to 200.25 with no work left behind (CO-72); fewer engineers move every date
```

68. **Appendix H, after its last row** (entry 3's text). After the row that starts `| A program tells the person it finished only if they asked:`, add the row of "Changes to the owner's earlier positions", below.

69. **Appendix I, after its last row** (entry 3's text). After the row that starts `| A device kept near full load while its person uses it`, add:

```text
| A thread filed that wasn't open, or one missed | no one by intent; the prose check, a stale remote or a squash resolved by hand | nothing | a thread the person drops in one step, or work unseen until a later scan or their own look | §36.6, §36.7, §36.9 | the design (Q-THR-9) |
| A previewed push in an attached session runs the repository's own git hooks | whoever can write that repository's hooks, as for any push the person makes | nothing past the push the person approved | what the hooks do, as with the person's own push | §36.12 | the owner (Q-THR-3; CO-73) |
| Dropped work kept 30 days, then gone | no one by intent | the person's storage for 30 days | work restorable until then; ignored files never kept, but listed first | §36.13 | the owner (Q-THR-4; CO-73) |
```

### Changes to Appendix K

Appendix K is entry 1's, so every item here changes its text, as entry 3 left it. The items continue the numbering above, in the appendix's order. Nothing waits on a thread: no run, call or agent is held by an open thread. Four rows change, each naming its decision: K-83, since Finish's approval is kind 30; K-93, since the end check's scan runs beside the outcome checks; K-95, since a question still waiting when its run ends becomes an open thread; and one is new, K-99, a Drop waiting for the device that holds the folder.

70. **Appendix K, the lead-in** (entry 3's text). Replace:

```text
as it stands once §34 and §35 are folded in (D-PAR-1, R-PAR-8).
```

with:

```text
as it stands once §34 to §36 are folded in (D-PAR-1, R-PAR-8).
```

71. **Appendix K, the notes** (entry 3's text). Replace:

```text
- **Change** marks a row that §34 or §35 changed ("changed"), added ("new"), or gave a default the design hadn't stated ("bounded"), with the decision that did it.
```

with:

```text
- **Change** marks a row that §34, §35 or §36 changed ("changed"), added ("new"), or gave a default the design hadn't stated ("bounded"), with the decision that did it.
```

72. **K-83.** Replace:

```text
| K-83 | Scheduling (kind 29) or sharing (kind 28) a program | §29.10, §29.11, §16.3 | the person's request | — | its request's not_after | — | approval | — |
```

with:

```text
| K-83 | Scheduling (kind 29) or sharing (kind 28) a program, or finishing open threads (kind 30) | §29.10, §29.11, §36.12, §16.3 | the person's request | — | its request's not_after | — | approval | changed: D-THR-8 |
```

73. **K-93** (entry 3's text). Replace:

```text
| K-93 | A run's outcome checks, at its end, on its first pass and on each later item | §31.7, §34.10, §35.7 | the run's end; the first pass's delivery; a later item's keeping | the run's other agents | the checks' own limits: a test command's `timeout_s`, within the run's budget; for a later item, the run's deadline | the run's `check` names what didn't finish; a later item not checked by the deadline is reverted, "tried, not kept" | job | changed: D-PAR-10, D-DUE-3, D-DUE-4 |
```

with:

```text
| K-93 | A run's outcome checks, at its end, on its first pass and on each later item; at its end, beside them, its end check's scan | §31.7, §34.10, §35.7, §36.10 | the run's end; the first pass's delivery; a later item's keeping | the run's other agents | the checks' own limits: a test command's `timeout_s`, within the run's budget; for a later item, the run's deadline; for the scan, 30 s | the run's `check` names what didn't finish; a later item not checked by the deadline is reverted, "tried, not kept"; what the scan didn't finish is filed as unverified, and the run ends | job | changed: D-PAR-10, D-DUE-3, D-DUE-4, D-THR-10 |
```

74. **K-95** (entry 1's text). Replace:

```text
| K-95 | `ask_person` in a run the person attends | §33.5, §34.7 | nothing until the agent has nothing else, then the run; the agent, for a model set to ask and wait | the agent's other work; the run's other agents | none by default: its program's question timeout, where set | the recommended choice, "Decided for you" | person | changed: D-PAR-3 |
```

with:

```text
| K-95 | `ask_person` in a run the person attends | §33.5, §34.7, §36.6 | nothing until the agent has nothing else, then the run; the agent, for a model set to ask and wait | the agent's other work; the run's other agents | none by default: its program's question timeout, where set | the recommended choice, "Decided for you"; a question still waiting when its run ends otherwise becomes an open thread, its card still answerable, never answered by silence | person | changed: D-PAR-3, D-THR-2 |
```

75. **After K-98** (entry 3's text). After the row that starts `| K-98 |`, add:

```text
| K-99 | A Drop the person made from one device for work in a folder on another that is offline | §36.13 | the person's request | the thread stays listed, "Drop waits for dana-laptop"; the person's other work | none: the device's return, when its daemon archives and then removes | — | device | new: D-THR-9 |
```

### Changes to the owner's earlier positions

One position the owner took before changes, with the owner's words, what changes, and what moves it. The owner approved it on 2026-12-07 (CO-73), and Appendix H gains a row for it (below).

1. **A harness's permission prompt comes to the person where they are** (CO-52, Q-HARN-19). The owner chose "Ask me where I am (Recommended)": "Where the harness can relay its permission prompts (Codex's control channel, Claude Code's channels), the prompt comes to the device you sent the run from." **What changes:** in a Finish all run sent to an attached session whose harness lets a hook allow a command, Claude Code's PreToolUse among them, the batch's one approval covers exactly the previewed `git` commands, in that repository, for that run, so their prompts don't come; every other prompt still comes as decided (D-THR-8, §36.12). **Approved by the owner 2026-12-07 (CO-73)**: "Approve (Recommended)", after Q-THR-3's "One preview, one approval (Recommended)".

Appendix H's row:

```text
| A harness's permission prompt comes to the person where they are: "Ask me where I am" | CO-52 (Q-HARN-19) | in a Finish all run sent to an attached session whose harness lets a hook allow a command, the batch's one approval covers exactly the previewed `git` commands, in that repository, for that run; every other prompt comes as decided | CO-72, CO-73 (Q-THR-3) | §7.12, §36.12 |
```

### DESIGN-UI.md

Open threads get an indicator on every surface, and a review. Each edit below cites COMPUTE §36 and CO-72 or UI-45, as entries 1 and 3 cite §34 and §35. An edit that builds on an earlier entry's edit to the same place says so.

1. **Owner statements.** After entry 2's UI-44 statement (its item 1), the line that starts `> UI-44 (2026-12-06):`, add a blank line and:

```text
> UI-45 (2026-12-07): "Also i think the idea of "no work left behind" should have a ui afoirdance, where there is an indicator of open questions and unmerged work at all times, that the user can review." (DESIGN-SECOND-PASS.md, entry 4; COMPUTE §36, CO-72)
```

2. **Bot, the lead.** Replace "the current harness, the current model, the agent count and the compute balance, and below them the current session (UI-9)" with "the current harness, the current model, the agent count, the compute balance and the indicator of what's left open (UI-45; COMPUTE §36.11), and below them the current session (UI-9)".
3. **T1, the bot.** After "The pills, the session pill among them (UI-9), which names the current session and the share of the context it uses;", add:

   > and, after the compute balance, the indicator of what's left open, "2 questions · 3 unmerged", "5 open" on a narrow screen and "Nothing left behind" at zero, its number amber once a thread has waited on the person more than 7 days, which opens T35; under the session pill, "2 open threads here" when the session works where threads are open (COMPUTE §36.11, §36.14; UI-45);
4. **T19, a run in a harness.** After "the result, with why it stopped, a plan's limit as the harness says it.", add: "After it, what the run left open in the session's folder, as T29 shows it (COMPUTE §36.10; CO-72)."
5. **T29, a checked result.** Replace "or the fallback the person set, named | COMPUTE §31.7, §31.9, §31.11 |" with "or the fallback the person set, named; after the whole result, "Left open: 1 question, 1 branch not merged", each with its next step and Finish and Drop, a work item opening on its diff and a summary of the change, never in place of the result (CO-72) | COMPUTE §31.7, §31.9, §31.11, §36.10 |". Entry 3's item 12 adds to the same row, earlier in it.
6. **T32, a question.** After entry 1's addition after ""Decided for you" with the choice a run no one attended took;" (its item 7, which ends "(`ask_person`'s `withdraw`);"), add:

   > a question still waiting when its run ends stays, an open thread in T35, and answering it continues the run; "Use the recommended answer" shows the whole answer before one tap sends it, and no answer is ever taken from silence (COMPUTE §36.6, §36.12; CO-72);
7. **T33, What I understood.** After entry 3's words "the later work the agent will do or offer if time allows" (its item 13), add: "; the person's own questions and requests, each answered, saying where, or left open (`asks`, COMPUTE §36.6; CO-72)".
8. **T35 to T37.** After the row that starts `| T34 | Instructions |`, add:

```text
| T35 | Left open | Opened by the indicator (T1, ur.io's Bot, D1): Waiting on you first, what waits now and the open questions; then each folder's or repository's threads, questions first and oldest first, a first scan's older backlog as one group; then Waiting on others, the threads that wait on a reviewer, CI or upstream, never amber; then Recently closed, the last 7 days, each with what closed it, and Dropped, the last 30 days, each with Restore; each row its title, next step, where (device and folder, or repository and branch), age, amber past 7 days waiting on the person, and source (the run, the session and its harness, or the folder), with Finish and Drop; Finish all for a group and for the whole list; size tiers as every list's | UI-45; COMPUTE §36.11; CO-72, Q-THR-7, Q-THR-12 |
| T36 | Finish | The preview, for one thread or a batch: each repository with what will be committed, merged and pushed by its practice ("merge --no-ff into main, then push origin", or "open a pull request"), its conflict check against the current default branch, whether its branch is first brought up to date, where it runs (this device's Harness, an enclave, or "Claude Code on dana-laptop"), the checks it runs first, and the order of a repository's threads; a question's whole answer before it is sent; one approval for the batch, with "Always for this repository"; a repository with no session open to finish it says so | COMPUTE §36.12, §16.3; Q-THR-3, Q-THR-11 |
| T37 | Drop | What would be lost: the commits found nowhere else, the uncommitted changes, the untracked files, each stash, and the ignored files the removal deletes, with their sizes; "Archived for 30 days, with Restore", ignored files excepted; for an open pull request, "Close the pull request too", off, which asks; for a question, the default that stands; Drop | COMPUTE §36.13; Q-THR-4 |
```

9. **The terminal, the pills.** After the pills' layout, the indicator is always the last pill: after the row that starts `| Stop | what runs, with its cost so far;`, add the row: "| Left open | the indicator, always shown: "2 questions · 3 unmerged", or "Nothing left behind"; its takeover is the review, what waits now first, each thread's choices, Finish first, then Drop, under the arrows; `/threads` opens it too | T35, T36, T37 |". The layout's drawing stays as it is.
10. **CN1, the console.** Replace "the session's name and its context share at the left of the pills | UI-32; COMPUTE §7.11 |" with "the session's name and its context share at the left of the pills, and the indicator of what's left open at their right; "2 open threads here" in the hint line when `ur` opens where threads are open | UI-32, UI-45; COMPUTE §7.11, §36.11, §36.14 |".
11. **CN9.** After the row that starts `| CN8 | Coming back |`, add:

```text
| CN9 | Left open | The console's takeover of T35, from the indicator's pill or `/threads`: its groups and rows as text, Up and Down choosing, Enter opening a thread, whose choices, Finish first, then Drop, are under the arrows, each showing T36's or T37's preview before Enter does it; Escape to the prompt | UI-45, UI-36; COMPUTE §36.11 |
```

12. **D1, the menu.** Replace "Then Devices (D2), Listeners (D3) and Programs (D4)." with "Then Devices (D2), Listeners (D3) and Programs (D4), and a Left open row, the indicator's words, which opens the app at T35 (UI-45; COMPUTE §36.11)."
13. **The web app.** After "and Bot shows the run with the agents' feed beside it, so the control view stays in sight.", add: "Bot's top row carries the indicator of what's left open, as the app's does (T1; UI-45)."
14. **Settings › Agents.** Beside entry 1's and entry 3's defaults (entry 1's item 11, entry 3's item 14), add:
    - "Folders", the folders whose repositories are read for work left behind, each with how many repositories it holds, Add folder and Remove (COMPUTE §36.8):

      > The repositories in these folders are checked for work that isn't merged. Nothing outside them is read.
    - "Weekly digest of what's left open", off, with its day and time; it names only what changed since the last one (§36.15).
    - For each repository with threads: the branch its work merges into, how Finish merges it (merge or pull request), and "Finish without asking", a standing approval, with Revoke (§36.12).
15. **The follow-on changes.** After entry 3's row that starts "| The apps and localizations | The deadline's words", add the row: "| The apps and localizations | What's left open: the indicator's words ("2 questions · 3 unmerged", "5 open", "Nothing left behind"), "2 open threads here", "Left open", Finish, Finish all, Drop, Restore, "Use the recommended answer", Waiting on you, Waiting on others, Recently closed, Dropped, gone unmerged, the previews' words and Settings › Agents' folders, digest and repositories, in all 30 locales | COMPUTE §36; CO-72, UI-45 |".

**To mock in the second pass.** These continue the T and CN series, numbered as above:
- T1's indicator in the top row, at zero and amber, with "2 open threads here";
- T35 with each group, Waiting on others, Recently closed and Dropped, and a first scan's backlog as one group;
- T36 for one thread and for Finish all, with its conflict checks;
- T37 with what would be lost, ignored files among it;
- T29's and T19's Left open;
- CN9 and the console's indicator pill;
- D1's Left open row;
- Settings › Agents' folders, digest and repositories.

### Tests

*2026-12-07. THR-1 to THR-17: INTEGRATION.md section 10's tests for CO-72 and UI-45, no work left behind
(DESIGN-COMPUTE §36), in section 10's format. Their gate is the second pass, after entry 1's PAR tests and entry 3's
DUE tests: none of them gates version 0 or a milestone's exit of the current design. A milestone that reads "second
pass, on M11" names the part of the current design the test builds on. Links to the PAR and DUE tests point to entries
1 and 3's tests in this document, and links to other tests point to INTEGRATION.md.*

Each block goes into section 10 when entry 4 is folded in, after entries 1 and 3, with entry 5:

| Block | Goes into |
|---|---|
| The tests at a glance | 10.4, after the DUE area |
| THR. No work left behind | 10.10, a new area after DUE |
| SITE-7, changed at the fold | 10.10: SITE-7's sources and its first step, for UI-44 (entry 2) and UI-46 (entry 5) |
| The map | 10.5: CO-72's, UI-44's, UI-45's and UI-46's new rows, and the rows the THR tests join |
| Coverage by surface | 10.6: the rows the THR tests add or change |
| Order, cadence and gates | 10.7: the priorities' counts, wave 8 with the THR tests after the DUE tests, the leg-runs and the gates |
| The owner's decisions | 10.9: decision 1 |
| Section 10's opening | the opening's counts and its dated paragraph |

**To fold.** After entries 1 and 3's folds, in the section-10 generator (e2e-plan), run
`python3 patch16_thr.py --into .`, then `render.py` and `check.py`, and put the new `section10.md` in place of
INTEGRATION.md's section 10. Edit section 1's count of tests by hand, as for entries 1 and 3. Entry 2's item 5, SITE-7's
seventh point, has no patch of its own: this patch makes it with entry 5's eighth where SITE-7 still reads "the six
points", and adds entry 5's alone where entry 2's was made by hand.

#### The tests at a glance

*Into 10.4, after the DUE area.*

**THR.** No work left behind: open questions and unmerged work (second pass)

| Test | What happens | Pri. | Milestone | Legs |
|---|---|---|---|---|
| [THR-1](#thr-1) | A question left open stays open | P0 | second pass, on M11 | stack (ScriptedModel) |
| [THR-2](#thr-2) | A question in the last message, in either mode | P1 | second pass, on M11 | stack (ScriptedModel) |
| [THR-3](#thr-3) | The person's own questions are answered or kept | P1 | second pass, on M12a | stack (ScriptedModel) |
| [THR-4](#thr-4) | Every kind of unmerged work is found | P0 | second pass, on M11 | stack (recorded harnesses, a fake git host) |
| [THR-5](#thr-5) | The Harness's own leftovers are kept | P1 | second pass, on M11 | stack (ScriptedModel) |
| [THR-6](#thr-6) | An attached session's work and questions | P1 | second pass, on M11 | stack (recorded harnesses, a fake git host) |
| [THR-7](#thr-7) | Closed only on evidence, never silently | P0 | second pass, on M11; pull requests on M13b | stack (ScriptedModel, a fake git host) |
| [THR-8](#thr-8) | The indicator, on every surface, at all times | P0 | second pass, on M11; ur.io on M13a | stack (a pseudo-terminal, ScriptedModel) |
| [THR-9](#thr-9) | The review and its keys | P1 | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel) |
| [THR-10](#thr-10) | Finish a question, and finish work | P0 | second pass, on M11 | stack (ScriptedModel, recorded harnesses, a fake git host) |
| [THR-11](#thr-11) | Finish all, after one preview and one approval | P1 | second pass, on M13a | stack (ScriptedModel, recorded harnesses, a fake git host) |
| [THR-12](#thr-12) | Drop archives first, and restores for 30 days | P0 | second pass, on M11 | stack (ScriptedModel) |
| [THR-13](#thr-13) | A guided run files what it leaves, and never pushes for it | P0 | second pass, on M11 | stack (ScriptedModel) |
| [THR-14](#thr-14) | Starting where threads are open | P1 | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel) |
| [THR-15](#thr-15) | A program finishes its own threads only within its standing approval | P1 | second pass, on M13a | stack (ScriptedModel) |
| [THR-16](#thr-16) | Nothing leaves the person's devices in the clear | P0 | second pass, on M11 | stack (ScriptedModel, a fake git host) |
| [THR-17](#thr-17) | The bench measures what's left behind | P1 | second pass, on M11; settings on M12a | stack (the bench's runner, scripted models, fake providers) |

#### THR. No work left behind: open questions and unmerged work (second pass)

<a id="thr-1"></a>

##### THR-1. A question left open stays open

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-72, UI-45, CO-65*

An `ask_person` question still waiting when its run ends stays as an open thread: counted by the indicator, answerable
in its card, its answer continuing the run; it closes only on the answer, the agent's withdrawal or the person's Drop,
never on silence.

**Who:** dana (laptop, phone), an agent on a scripted model in guided mode whose task asks which of two release
branches to fix, its recommended choice B.

1. The agent calls `ask_person` with the question, choices A and B, B recommended; the call answers at once and the
   agent goes on. Dana stops the run from the Stop pill before answering. The result ends with "Left open: 1
   question", a `thread` event files it, and the indicator on her phone and laptop reads "1 question · 0 unmerged".
2. Two days later Dana opens the review on the phone: the question waits under Waiting on you, its card answerable.
   She taps "Use the recommended answer": the card shows the whole answer it will send, "B: fix release-2.4", and one
   more tap sends it. The thread closes with her answer as its evidence, the run continues with the answer as its next
   message, and the thread shows under Recently closed.
3. In a second run the agent withdraws its question once it finds the answer in the repository: no thread is filed. In
   a third, Dana drops the question: it closes as dropped, the agent's stated default stands, and the run isn't
   continued.

**Holds**

- A question nobody answers stays open, counted and listed, however long it waits; nothing answers it by silence or
  age, and "Use the recommended answer" never sends before the whole answer is shown.
- Each close records who closed it, when and the evidence: Dana's answer, the agent's withdrawal, or Dana's Drop.

**Also:** A run no one attends takes the recommended choice, "Decided for you", and files no thread. A question from
an enclave's agent is labeled with its enclave.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Threads` (List, Finish, Drop); CLI: `ur harness`,
`ur threads`; bot tools: `ask_person`; services: evs, api, push; outside: ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr1`. *Builds on* DESIGN-COMPUTE §36 (D-THR-2, D-THR-5, D-THR-8, D-THR-9),
§36.6, §36.9, §33.5; DESIGN-UI.md T32, T35.

<a id="thr-2"></a>

##### THR-2. A question in the last message, in either mode

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-72, CO-56*

A run that ends with a question to the person in its last message files it: guided mode's end check catches it, its
prompt having said to ask through `ask_person`, and lean mode's deterministic check of the last paragraph finds it; a
false one is dropped in one step, and the bench counts it.

**Who:** sam (laptop), an agent on a scripted model run once guided and once lean, whose last message ends "Want me to
also update the docs?", and a second scripted run whose last paragraph quotes someone else's question.

1. In guided mode the run ends with the offer in its last message: the end check files it as a question, "Want me to
   also update the docs?", with Yes, No and Other; the result shows it under "Left open" after the whole result,
   without repeating it there.
2. In lean mode the same last message is caught by the check of the last paragraph, a sentence put to Sam that ends
   with a question mark: the same thread is filed.
3. Sam sends his next message in that session: the thread closes, his message its evidence.
4. The second run's last paragraph quotes a question that isn't put to Sam: no thread is filed. A scripted false
   filing, which Sam drops as not a question, is counted for the bench as a false filing of the prose check.

**Holds**

- The check reads only the last paragraph, and files a question only when it is put to the person; its list of phrases
  is the bench's.
- A question in the last message is never answered for Sam, and "Left open" never replaces the result.

**Also:** An offer of more work during the run is still turned into a later item; only the last message's question
becomes a thread.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Threads` (List, Drop); CLI: `ur harness`; services: evs,
api; outside: ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr2`. *Builds on* DESIGN-COMPUTE §36 (D-THR-2, Q-THR-9), §36.6, §36.10;
DESIGN-UI.md T29.

<a id="thr-3"></a>

##### THR-3. The person's own questions are answered or kept

*P1 · second pass, on M12a · stack (ScriptedModel) · from CO-72, CO-65, CO-60*

The person's prompt holds two questions and a request; the intent note lists them as `asks`, the last plan marks each
answered or files it, and the reviewer checks the marks against the result, so an ask the result skipped is kept as an
open thread.

**Who:** dana (laptop), an agent on a scripted model in guided mode with a stronger reviewer paired, a repository, and
the prompt "Why does the cache test flake? Is the retry safe? And rename the helper."

1. The first plan's intent note lists three `asks`. The agent renames the helper and explains the flake, and its last
   plan marks all three answered, the second "in my last message", though the message never answers it.
2. The reviewer's delivery consult checks each mark against the result and names the second as unanswered: the end
   check files it, "Is the retry safe?", and the result shows each ask with its mark.
3. Dana taps Finish on it: the run continues with the ask as its prompt, the answer comes, and the thread closes with
   that answer as its evidence.
4. With no reviewer, a scripted run whose last plan leaves one ask unmarked gets guided mode's one follow-up, and the
   agent files the ask with why.

**Holds**

- A mark of answered is the agent's claim and closes nothing by itself: with a reviewer it is checked, and without one
  the result shows it as the agent's mark.
- In guided mode no ask leaves the run unaccounted for: each is answered, filed, or after the follow-up filed by the
  Harness.

**Also:** In lean mode `asks` is offered, and required only where the bench found the model gains. T33 lists the asks.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Threads` (List, Finish); CLI: `ur harness`,
`ur harness reviewer`; bot tools: `work_plan`, `reviewer_ask`; services: evs, api; outside: ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr3`. *Builds on* DESIGN-COMPUTE §36 (D-THR-2, Q-THR-10), §36.6, §31.10, §33.6;
DESIGN-UI.md T33, T29.

<a id="thr-4"></a>

##### THR-4. Every kind of unmerged work is found

*P0 · second pass, on M11 · stack (recorded harnesses, a fake git host) · from CO-72, CO-52*

At a session's end the scanner reads git itself in the session's repository and files every kind of unmerged work:
uncommitted changes, untracked files, unpushed commits, a branch with no upstream, a branch not in the default branch,
a worktree made with raw git, a stash and an open pull request; it runs nothing the repository's config names.

**Who:** dana (laptop with a recorded Claude Code session open in `~/src/app`), a fake git host with the repository
and its pull requests, her connection to it, and the repository prepared with each state, a worktree under a temporary
folder among them, and `core.fsmonitor` set to a script that writes a marker file.

1. The session ends: the scanner reads the repository and files one thread each: the uncommitted and untracked
   changes; `fix-cache`, 2 commits no remote ref holds; `spike`, a branch with no upstream; `feature/login`, pushed
   but not in `main`; the worktree under the temporary folder, marked at risk; the stash; and pull request #12, open,
   read through the connection.
2. Each thread shows its title, next step, where and source, "Claude Code on dana-laptop"; the indicator reads "0
   questions · 7 unmerged".
3. A colleague's branch on the shared remote, which no run or session of Dana's pushed, is never filed; nor is
   `gh-pages`, with no merge base, nor `main`, which is only behind.

**Holds**

- The marker file never appears: the scan runs no hook, filter or fsmonitor, and starts no process.
- "Pushed" is decided against the host's branch heads read at the scan: a commit any remote ref holds counts as
  pushed.

**Also:** Without the connection, the remote-tracking refs are used, each thread saying how old they are, and pull
request #12 isn't listed; the branch is judged by `main` alone.

*Uses* sdk: `Threads` (List), `HarnessRuns` (List); CLI: `ur threads`, `ur install`; services: evs, api; outside:
recorded harnesses, a fake git host.

*In* `user_thr_test.go`, `TestE2eUserThr4`. *Builds on* DESIGN-COMPUTE §36 (D-THR-3, D-THR-4), §36.7, §36.8, §13.4,
§13.7.

<a id="thr-5"></a>

##### THR-5. The Harness's own leftovers are kept

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-72, CO-67, CO-69*

A run's own leftovers become open threads: a later list, a parked call past its run, a job's unread result, a child's
branch not merged back, and a local workspace's unsaved work, pushed to the run's own branch in EVS before the
workspace is removed.

**Who:** dana (laptop, phone), an agent on a scripted model with a repository in EVS, a 30-minute deadline, a later
list of three items, a parked push, a long job and a writer child.

1. At the deadline the run stops: the later list of 3 items is filed as one thread, which names `ur/<run>/tried/1`,
   where a reverted later item was pushed first; the parked push, still waiting for approval, is filed, its Finish the
   approval and its Drop the withdrawal; the child's `ur/<parent>/<child>` branch, not merged back, is filed.
2. The job ends after the run, its result never read: a thread is filed, and its Finish continues the run with the
   result.
3. The workspace held uncommitted edits: before it is removed they are pushed to EVS on `ur/<run>/open`, which is
   filed; then the workspace is removed.
4. Dana approves the parked push from the review: the call runs, and its thread closes with the approval as its
   evidence.

**Holds**

- Nothing in a workspace is lost unseen: its unsaved work is in EVS before the workspace is removed.
- Each leftover is one thread, and closing one closes no other.

**Also:** A run that leaves nothing files nothing, and says nothing of it.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Threads` (List, Finish), `GetApprovals`; CLI: `ur harness`,
`ur threads`; bot tools: `git`, `job_read`, `agent_launch`, `work_plan`; services: evs, api, push; outside:
ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr5`. *Builds on* DESIGN-COMPUTE §36 (D-THR-3, D-THR-10), §36.7, §34.6, §34.8,
§35.7, §35.9, §7.5.

<a id="thr-6"></a>

##### THR-6. An attached session's work and questions

*P1 · second pass, on M11 · stack (recorded harnesses, a fake git host) · from CO-72, CO-52, UI-45*

An attached session reports its working folder at its start and gets that folder's open threads as context; at its
end, or an hour idle, its folder is scanned and its last message checked for a question, from the transcript the
record keeps.

**Who:** sam (laptop with a recorded Claude Code session and a recorded Codex session, phone), each in its own
repository, the first with two open threads from an earlier session and one Sam dropped last week.

1. Sam opens Claude Code in the repository with two open threads: its SessionStart hook reports the folder, and the
   session's context gets the two threads, with their titles, next steps and ids, the dropped one marked dropped, and
   the repository's open pull requests, read-only.
2. The Codex session's last message ends "Should I bump the version too?", and the session goes idle: an hour later
   the scanner checks the transcript the record kept and files the question, and scans the folder, filing a branch not
   merged.
3. The Claude Code session ends with uncommitted changes: the scanner files them at its end hook, and the console's
   indicator on the laptop and the bot tab on the phone count them.
4. Sam resumes the Codex session and answers: the question closes, his message its evidence.

**Holds**

- The scanner is the daemon's: no agent calls it, and no session's model reads its findings but the threads added at
  SessionStart.
- Only Sam's own devices see the threads, and no thread is ever closed by a session's word.

**Also:** A harness whose transcripts the record doesn't keep has its folder scanned, and no question check. A session
that ends before an hour idle is checked at its end.

*Uses* sdk: `Threads` (List), `HarnessRuns` (Offers); CLI: `ur install`, `ur threads`; MCP: `threads_list`,
`thread_file`; services: evs, api; outside: recorded harnesses, a fake git host.

*In* `user_thr_test.go`, `TestE2eUserThr6`. *Builds on* DESIGN-COMPUTE §36 (D-THR-4, D-THR-11), §36.8, §36.14, §7.12,
§24.8.

<a id="thr-7"></a>

##### THR-7. Closed only on evidence, never silently

*P0 · second pass, on M11; pull requests on M13b · stack (ScriptedModel, a fake git host) · from CO-72*

Threads close by themselves only on evidence, each close its own and shown under Recently closed: reachability, a
merged pull request, a rebase merge by per-commit patch ids, and a squash without a pull request by the whole diff's
patch id; work that vanishes unmerged stays as gone unmerged until the person confirms it.

**Who:** dana (laptop), a fake git host with her repository, her connection to it, and five filed threads: `a`
(fast-forwarded), `b` (merged by a pull request), `c` (rebase-merged), `d` (squash-merged without a pull request, 3
commits) and `e` (its pull request closed unmerged by a colleague).

1. The scan after the merges: `a` closes on reachability, `b` on the merged pull request the host reports, `c` on its
   commits' patch ids, and `d` on its whole diff's patch id, though `git cherry` alone finds none of its 3 commits;
   each close records its evidence, "merged as 4f2a9c1 into main", and shows under Recently closed for 7 days.
2. Merging `a` closes `a` alone: the same run's later list and `b`'s thread stay open until their own evidence.
3. `e`'s pull request is closed unmerged by the colleague: the thread becomes gone unmerged, naming who closed it,
   stays counted, and closes only when Dana confirms it with Drop.
4. A branch deleted on the remote while its commits are in `main` closes as merged; one deleted with commits found
   nowhere else becomes gone unmerged; a remote branch marked gone is shown as a hint, never taken as proof.

**Holds**

- Nothing closes a thread but evidence or Dana's own Finish or Drop: not age, not a run's end, not an agent's word.
- A squash resolved by hand, matching no patch id, stays open until Dana closes it.

**Also:** A local merge into `main` that isn't pushed closes the branch's thread and opens one for `main`'s unpushed
commits.

*Uses* sdk: `Threads` (List, Drop); CLI: `ur threads`; services: evs, api; outside: ScriptedModel, a fake git host.

*In* `user_thr_test.go`, `TestE2eUserThr7`. *Builds on* DESIGN-COMPUTE §36 (D-THR-3, D-THR-5), §36.7, §36.9;
DESIGN-UI.md T35.

<a id="thr-8"></a>

##### THR-8. The indicator, on every surface, at all times

*P0 · second pass, on M11; ur.io on M13a · stack (a pseudo-terminal, ScriptedModel) · from CO-72, UI-45, UI-32*

The indicator of open questions and unmerged work is always shown, in the console, the bot tab, ur.io's web app and
the desktop menu: "2 questions · 3 unmerged", "Nothing left behind" at zero, the total on a narrow screen, amber only
once a thread has waited on the person 7 days; it counts each thread once, from the records.

**Who:** dana (laptop's terminal, phone, desktop menu, ur.io in a browser), two open question threads and three open
work threads, one of them a pull request waiting 9 days for a colleague's review, and one a branch untouched for 8
days.

1. The console shows the pill "2 questions · 3 unmerged" at the pills' right end; the bot tab's top row, ur.io's Bot
   and the desktop menu's Left open row read the same.
2. The number is amber: the branch has waited on Dana 8 days since its last commit. The pull request, waiting on the
   colleague, is under Waiting on others and turns nothing amber. A new commit on the branch resets its age, and the
   amber clears.
3. Dana drops the open threads one by one: every surface reads "Nothing left behind", quietly, and stays shown.
4. Dana's phone at its narrowest layout shows "5 open".

**Holds**

- Each thread counts once, from the thread records, never from a scan made to draw the count; a closed or dropped
  thread is never counted.
- Needs you shows only while something waits now, beside the indicator, which is always shown.

**Also:** A thread's age counts only while it waits on Dana, from its last activity. The line renderer shows the
indicator in its status line.

*Uses* sdk: `Threads` (List, AddListener); CLI: `ur`, `ur threads`; services: evs, api; outside: a pseudo-terminal,
ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr8`. *Builds on* DESIGN-COMPUTE §36 (D-THR-6, Q-THR-6, Q-THR-7, Q-THR-12),
§36.11; DESIGN-UI.md T1, CN1, D1.

<a id="thr-9"></a>

##### THR-9. The review and its keys

*P1 · second pass, on M11 · stack (a pseudo-terminal, ScriptedModel) · from CO-72, UI-45, UI-36, CO-63*

The review lists what waits now first, then each folder's threads, questions first and oldest first, then Waiting on
others, Recently closed and Dropped; in the console every key does one thing.

**Who:** sam (laptop's terminal), an agent's question waiting now, open threads in two repositories, one waiting on a
reviewer, and one closed and one dropped thread.

1. Sam presses Down to the pills and Enter on Left open: the takeover lists Waiting on you, with the question waiting
   now, then `app`'s threads and `web`'s, questions first and oldest first, then Waiting on others, Recently closed
   and Dropped.
2. Up and Down choose; Enter opens a thread, whose choices, Finish first, then Drop, are under the arrows, each
   showing its preview before Enter does it. Escape goes to the prompt, keeping the draft.
3. Sam types `/threads`: the same review opens. `ur threads` in another terminal prints the same groups, with ids.

**Holds**

- Each key does the same thing in every state the test reaches, and no key needs pressing twice; Escape never finishes
  or drops anything.
- Each row shows its title, next step, where, age and source.

**Also:** On a phone the review folds each group under its count past its size tier.

*Uses* sdk: `Threads` (List); CLI: `ur`, `ur threads`; services: evs, api; outside: a pseudo-terminal, ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr9`. *Builds on* DESIGN-COMPUTE §36 (D-THR-7), §36.11; DESIGN-UI.md T35, CN9.

<a id="thr-10"></a>

##### THR-10. Finish a question, and finish work

*P0 · second pass, on M11 · stack (ScriptedModel, recorded harnesses, a fake git host) · from CO-72, CO-52*

Finish on a question answers it; Finish on work starts a run where the work is, which brings the branch up to date,
checks it, commits, merges by the repository's practice and pushes, the thread closing on the merge's evidence; a
failed check leaves it open; an unknown practice opens a pull request or asks once.

**Who:** dana (laptop with a recorded Claude Code session, phone), a fake git host, her connection to it, and three
repositories: `app`, whose history merges with merge commits; `api`, whose history merges pull requests; and `notes`,
with no merges and a host that takes no pull requests.

1. Dana taps Finish on `app`'s branch: the preview says "merge --no-ff into main, then push origin", where it runs,
   "Claude Code on dana-laptop", and the checks. A run goes to the session, which brings the drifted branch up to date
   with `main`, runs the tests, commits, merges and pushes, the push's prompt coming to Dana's phone, which she
   allows; the thread closes on the merge commit.
2. Finish on `api`'s branch opens a pull request instead: the thread is finishing, under Waiting on others while the
   review waits, and closes when the host reports it merged.
3. Finish on `notes` asks once, "Merge into main and push, or open a pull request?"; Dana picks merge, and the next
   Finish there doesn't ask.
4. In a second run `app`'s tests fail: nothing is merged, and the thread stays open, its row saying "tests fail: 2".

**Holds**

- Finish is Dana's act: no agent finishes a thread on its own, and every outward step asks as usual.
- With no harness session open on the laptop, Finish says to open one there, and the thread stays open, nothing
  waiting on it.

**Also:** Finish on the Harness's own branch in EVS runs a Harness run on the device Dana finishes from.

*Uses* sdk: `Threads` (List, Preview, Finish), `HarnessRuns` (Start), `GetApprovals`; CLI: `ur threads`; bot tools:
`harness_run`; services: evs, api, push; outside: ScriptedModel, recorded harnesses, a fake git host.

*In* `user_thr_test.go`, `TestE2eUserThr10`. *Builds on* DESIGN-COMPUTE §36 (D-THR-8, Q-THR-11), §36.12; DESIGN-UI.md
T36.

<a id="thr-11"></a>

##### THR-11. Finish all, after one preview and one approval

*P1 · second pass, on M13a · stack (ScriptedModel, recorded harnesses, a fake git host) · from CO-72, CO-67*

Finish all is one plan: repositories at once, one thread at a time within each, checked again after each; its preview
shows each repository's commits, merges and pushes with a conflict check, and one approval, kind 30, covers the batch,
an attached session's hook allowing exactly the previewed git commands.

**Who:** dana (laptop with a recorded Claude Code session, phone), a fake git host, and three repositories with open
work: `app` with two branches, the second of which conflicts with `main`, `api` with one, and `web` with a standing
approval.

1. Dana taps Finish all: the preview lists each repository's commits, merges and pushes, its conflict check finds
   `app`'s second branch conflicting with the current `main`, and `web` shows "Finish without asking".
2. Dana approves once, kind 30, on her phone: `app` and `api` run at once; within `app` the first branch is finished
   and its checks run again, then the second is brought up to date, its conflict resolved by the session, and checked
   again before it merges.
3. In the Claude Code session the hook allows exactly the previewed `git` commands for that run, so their prompts
   don't come; a command outside the preview prompts Dana as usual.
4. `web` runs with no approval, under its standing approval.

**Holds**

- One approval covers the batch's previewed commands and nothing else: no push outside the preview runs without its
  own approval.
- Within a repository, no thread merges before the one ahead of it has merged and its checks have passed again.

**Also:** Dana revokes `web`'s standing approval in Settings › Agents: the next Finish all asks for it too.

*Uses* sdk: `Threads` (Preview, Finish), `GetApprovals`; CLI: `ur threads`; bot tools: `harness_run`; services: evs,
api, push; outside: ScriptedModel, recorded harnesses, a fake git host.

*In* `user_thr_test.go`, `TestE2eUserThr11`. *Builds on* DESIGN-COMPUTE §36 (D-THR-8, Q-THR-3), §36.12, §16.3;
DESIGN-UI.md T36.

<a id="thr-12"></a>

##### THR-12. Drop archives first, and restores for 30 days

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-72*

Drop shows what would be lost, ignored files included; archives the branch, the working tree with its untracked files
and each stash as refs in one bundle in the person's vault; then removes only what the thread names, never by force;
Restore brings it back for 30 days.

**Who:** sam (laptop, phone), a repository in a folder he added, with a worktree holding uncommitted and untracked
changes and an ignored 2 GB build cache, a stash, a branch `spike` with commits found nowhere else, and another branch
that also contains `spike`'s first commit.

1. Sam taps Drop on the worktree's thread: the sheet lists the uncommitted changes, the untracked files and the
   ignored files with their sizes, which no archive keeps. He confirms: the working tree, untracked files included, is
   committed to an archive ref through a temporary index, its branch left as it is; the stash becomes an archive ref;
   the bundle is written to his vault; then the worktree is removed.
2. He drops `spike`: only `spike` is removed, never the other branch that contains its commit.
3. A file in another worktree changes after its sheet listed it: the removal stops, and the sheet shows it again.
4. Ten days later Sam restores the worktree's thread: the branch, the changes and the stash come back from the bundle,
   and the thread is open again. After 30 days the bundle is deleted, and the record keeps the commit ids and paths.

**Holds**

- Nothing is removed before its archive is in the vault, and nothing is removed but what the thread names.
- The removal is Sam's act, carried out by the daemon with the bundled git; no agent removes anything.

**Also:** Sam drops a thread from his phone while the laptop is asleep: the row says "Drop waits for sam-laptop", and
the archive and removal happen when it wakes. Dropping a parked call withdraws it.

*Uses* sdk: `Threads` (Preview, Drop, Restore); CLI: `ur threads`; services: evs, api; outside: ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr12`. *Builds on* DESIGN-COMPUTE §36 (D-THR-9, Q-THR-4), §36.13, §13.4,
Appendix K's K-99; DESIGN-UI.md T37.

<a id="thr-13"></a>

##### THR-13. A guided run files what it leaves, and never pushes for it

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-72, CO-56*

In guided mode a run that would end with found threads unfiled gets one follow-up to file them, never to merge or
push; the Harness then files what's left, marked found, and the run ends; in lean mode the Harness files them itself;
the check never loops.

**Who:** dana (laptop), an agent on a scripted model run once guided and once lean, whose run leaves a branch not
merged and a question in its last message and files neither, and a third run that can't read one of its repositories.

1. Guided: the agent replies without calling a tool; the end check finds the two threads and sends one follow-up:
   "Before you finish, 2 things are left open: branch fix-cache isn't merged, and your last message asks a question.
   File each with thread_file and say why it's left. Don't merge, push or delete anything for this."
2. The agent files the branch with why, "waiting on your review of the API change", and replies; the Harness files the
   question itself, marked found, and the run ends. The result comes whole, then "Left open: 1 question, 1 branch not
   merged".
3. Lean: the same run gets no follow-up; the Harness files both, marked found.
4. The third run's unreadable repository is filed marked unverified, and the run ends; no second follow-up comes.

**Holds**

- The follow-up never asks for a git action, and comes once at most.
- Found against declared is recorded for the bench: one declared and one found in guided mode, two found in lean.

**Also:** A child's threads go to its parent in its answer, and the root run files what's left, each naming the child.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener); CLI: `ur harness`; bot tools: `thread_file`, `threads_list`;
services: evs, api; outside: ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr13`. *Builds on* DESIGN-COMPUTE §36 (D-THR-10, Q-THR-5), §36.10, §7.4,
Appendix K's K-93.

<a id="thr-14"></a>

##### THR-14. Starting where threads are open

*P1 · second pass, on M11 · stack (a pseudo-terminal, ScriptedModel) · from CO-72, UI-45*

A session that starts where threads are open says so in one line; its agent gets the open threads, those recently
dropped and the repository's open pull requests, offers to finish them and never acts unasked; a folder's first scan
shows an old backlog as one group.

**Who:** sam (laptop's terminal), a repository with two open threads, one dropped last week and a colleague's open
pull request, and a newly added folder of 20 repositories holding 14 threads from before today.

1. Sam types `ur` in the repository: the hint line reads "2 open threads here", which opens the review at that folder.
2. Sam asks the agent to fix a test: its context holds the two threads, the dropped one marked dropped, and the
   colleague's open pull request, read-only; the agent mentions that the pull request touches the same file, and
   offers in its message to finish one thread, doing nothing with it.
3. Sam adds the folder of 20 repositories: its first scan shows one line, "14 found from before today", and one group
   in the review, which Sam drops together, archived first; no message is sent for each thread.

**Holds**

- The agent never finishes, drops or files over a thread it wasn't asked to, and never offers the dropped one again.
- The pull request is context, never a thread, and never Sam's work.

**Also:** An attached session gets the same context from its SessionStart hook.

*Uses* sdk: `Threads` (List, Drop); CLI: `ur`, `ur threads add`; bot tools: `threads_list`; services: evs, api;
outside: a pseudo-terminal, ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr14`. *Builds on* DESIGN-COMPUTE §36 (D-THR-11), §36.14, §36.8; DESIGN-UI.md
CN1, T35.

<a id="thr-15"></a>

##### THR-15. A program finishes its own threads only within its standing approval

*P1 · second pass, on M13a · stack (ScriptedModel) · from CO-72, CO-51*

A scheduled program's threads go to its owner; its run checks that its branch holds its commits; with finishing in its
standing approval its next run merges its own branches, and without it they wait for the person; a program never drops
a thread or answers for the person.

**Who:** dana (desktop as runner, phone), a nightly program that writes a branch in a repository, scheduled with a
standing approval that includes finishing its own threads, and a second program scheduled without it.

1. The 02:00 run leaves its branch unmerged: its check confirms the branch exists and holds the run's commits, and
   files the thread to Dana, grouped under the program.
2. The next night's run gets the open thread in context, merges the program's own branch by the repository's practice
   and pushes, within its approval: the thread closes on the merge.
3. The second program's branch stays open for Dana.
4. A run whose commits landed on another branch than the program's: the check finds the program's branch without them,
   and files a thread saying so.

**Holds**

- No program drops a thread or answers one of Dana's questions; a scheduled run's questions are decided for her and
  listed, and open no thread.
- Finishing stays within the approval's outward scope; a merge outside it pauses as any action outside the scope does.

**Also:** Changing the program voids its standing approval, as always, and the next run's finishing pauses with it.

*Uses* sdk: `Programs` (List), `Threads` (List); CLI: `ur program schedule`, `ur threads`; bot tools: `git`,
`work_plan`; services: evs, api, push; outside: ScriptedModel.

*In* `user_thr_test.go`, `TestE2eUserThr15`. *Builds on* DESIGN-COMPUTE §36 (D-THR-13), §36.16, §29.10; DESIGN-UI.md
T18.

<a id="thr-16"></a>

##### THR-16. Nothing leaves the person's devices in the clear

*P0 · second pass, on M11 · stack (ScriptedModel, a fake git host) · from CO-72, CO-25*

Thread records live only in the person's encrypted vault; the scan reads git on their own devices and enclaves, and a
thread holds no file's contents; servers see ciphertext; a Team's admins see nothing; the folders scanned are only
those the person added, never a disk's root.

**Who:** dana (laptop, an enclave in her own cloud), a repository with a secret in an uncommitted file, the server
fakes recording all they see, and an Admin of her Team.

1. A run's end files a thread for the uncommitted file: its record entry, kind 61, is sealed on the laptop; the server
   fakes see its writer, padded size and time, and no repository name, branch, path or title.
2. The thread's record holds the file's path and a count of changes, never its contents; the secret appears nowhere
   outside the laptop but as the vault's ciphertext.
3. The enclave's runs file their threads into Dana's vault the same way, and the Team's Admin lists none of them.
4. Dana tries `ur threads add /` and `ur threads add ~`: both are refused; `ur threads add ~/src` is accepted, and
   nothing outside it is read.

**Holds**

- No server learns a repository, branch, path, title or count; nothing joins DESIGN-COMPUTE §2.8's list.
- The host is read only through Dana's connection, from her own device, and the scan starts no process.

**Also:** A folder is added only by Dana's own act on /dev/tty or in the app, never by an agent or a harness process.

*Uses* sdk: `Threads` (List, Folders); CLI: `ur threads add`, `ur threads`; services: evs, api; outside:
ScriptedModel, a fake git host.

*In* `user_thr_test.go`, `TestE2eUserThr16`. *Builds on* DESIGN-COMPUTE §36 (D-THR-14, Q-THR-1), §36.18, §36.8, §2.8.

<a id="thr-17"></a>

##### THR-17. The bench measures what's left behind

*P1 · second pass, on M11; settings on M12a · stack (the bench's runner, scripted models, fake providers) · from
CO-72, CO-58*

The harness bench runs tasks that leave something open, and reports per model and mode the dropped questions,
unanswered asks and wrong marks, unmerged work at the end, found against declared and false filings; it keeps the
prose check's list and sets whether lean mode requires `asks`.

**Who:** URnetwork's bench host, two scripted models, one that asks and files what it leaves and one that leaves
questions in prose and branches unmerged, and dana's laptop.

1. The bench runs its tasks that leave something open on both models in both modes. Each result gives the questions
   dropped, the asks left unanswered and the answered marks that were wrong, the unmerged work at the end, found
   against declared, false filings by source, pull requests still open apart from those closed unmerged, and how long
   threads stayed open.
2. The second model's lean runs drop asks often: the bench requires `asks` for it in lean mode, admitted on the
   held-out tasks.
3. A phrase in the prose check's list files questions that weren't: the false filings show it, and the bench removes
   it from the list it keeps.

**Holds**

- Found against declared counts the threads the end check found that the agent didn't file, per model and harness.
- Dana's own record keeps, by model and harness, her threads opened, finished and dropped, how long each stayed open
  and those she dropped as false, for her own history; none of it reaches the bench.

**Also:** The same tasks run in the attached harnesses that the conformance runs drive, each reported by harness and
model.

*Uses* sdk: `Models` (Catalog); CLI: `ur models`; services: api, compute; outside: the bench's fixtures,
ScriptedModel, fake providers.

*In* `user_thr_test.go`, `TestE2eUserThr17`. *Builds on* DESIGN-COMPUTE §36 (D-THR-15), §36.17, §31.4.

#### SITE-7, changed at the fold

*Into 10.10: SITE-7's sources and its first step change, for UI-44 (entry 2) and UI-46 (entry 5). patch16_thr.py makes
both, entry 2's only where it isn't made yet.*

In [SITE-7](INTEGRATION.md#site-7), its sources now read:

*P2 · M13a · stack (Node, headless) · from UI-33, UI-35, UI-37, UI-38, UI-39, UI-40, UI-41, UI-42, UI-44, UI-46*

In [SITE-7](INTEGRATION.md#site-7), step 1 now reads:

1. The visitor opens ur.io/cli: the headline is "Get more from your AI", with the eight points under it, "Instant
   results", "Full audit trail", "Zero waits" and "No work left behind" among them; the two that carry figures read
   without them, since the bench hasn't published any.

#### The map

*Into 10.5: CO-72's row is new, and so are UI-44's, UI-45's and UI-46's; the THR tests join the others. Rows read as
they will once entries 1 to 5 are folded in.*

**DESIGN-COMPUTE, Appendix F: the owner's use cases.** Rows marked (n) are use cases Appendix F walks apart.

| Case | What it is | Tests |
|---|---|---|
| CO-25 | All Harness context history in EVS, continued anywhere | [BOT-4](INTEGRATION.md#bot-4), [ENC-3](INTEGRATION.md#enc-3), [SITE-3](INTEGRATION.md#site-3), [PAR-11](#par-11), [THR-16](#thr-16) |
| CO-51 | Programs on a schedule, approved ahead | [PROG-2](INTEGRATION.md#prog-2), [DUE-12](#due-12), [THR-15](#thr-15) |
| CO-52 | Run on an attached harness's model | [BOT-6](INTEGRATION.md#bot-6), [PAR-12](#par-12), [THR-4](#thr-4), [THR-6](#thr-6), [THR-10](#thr-10) |
| CO-56 | Strong models work with fewer rules, paced by a meter; small ones keep their guidance | [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [PAR-13](#par-13), [DUE-6](#due-6), [DUE-7](#due-7), [THR-2](#thr-2), [THR-13](#thr-13) |
| CO-58 | Make the Harness better, and cheap models much better | [MODEL-10](INTEGRATION.md#model-10), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17) |
| CO-60 | Say why pairing a stronger reviewer pays, and add amplifiers to the Harness | [BOT-11](INTEGRATION.md#bot-11), [THR-3](#thr-3) |
| CO-63 | A key does one thing whatever the context; a Stop pill stops a run | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12), [THR-9](#thr-9) |
| CO-65 | Help models think around the person's intent, as Claude Code does | [BOT-14](INTEGRATION.md#bot-14), [PAR-2](#par-2), [DUE-1](#due-1), [DUE-26](#due-26), [THR-1](#thr-1), [THR-3](#thr-3) |
| CO-67 | Minimize dependencies and work in parallel; never a bottleneck or a blocker | [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-3](#due-3), [DUE-8](#due-8), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-18](#due-18), [DUE-21](#due-21), [DUE-22](#due-22), [THR-5](#thr-5), [THR-11](#thr-11) |
| CO-69 | A deadline for every run: the critical first pass first, delivered early, later work only if there is time | [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-14](#due-14), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-20](#due-20), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-29](#due-29), [THR-5](#thr-5) |
| CO-72 | No work left behind: open questions and unmerged work kept until the person finishes or drops them | [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-4](#thr-4), [THR-5](#thr-5), [THR-6](#thr-6), [THR-7](#thr-7), [THR-8](#thr-8), [THR-9](#thr-9), [THR-10](#thr-10), [THR-11](#thr-11), [THR-12](#thr-12), [THR-13](#thr-13), [THR-14](#thr-14), [THR-15](#thr-15), [THR-16](#thr-16), [THR-17](#thr-17) |

**DESIGN-UI, the owner's statements.**

| Case | What it is | Tests |
|---|---|---|
| UI-32 | The console in the terminal | [BOT-13](INTEGRATION.md#bot-13), [THR-8](#thr-8) |
| UI-36 | A key does one thing no matter the context | [BOT-13](INTEGRATION.md#bot-13), [THR-9](#thr-9) |
| UI-44 | The CLI page says "Zero waits" | [SITE-7](INTEGRATION.md#site-7) |
| UI-45 | An indicator of open questions and unmerged work at all times, which opens the review | [THR-1](#thr-1), [THR-6](#thr-6), [THR-8](#thr-8), [THR-9](#thr-9), [THR-14](#thr-14) |
| UI-46 | The CLI page says "No work left behind" | [SITE-7](INTEGRATION.md#site-7) |

#### Coverage by surface

*Into 10.6: the rows the THR tests add or change. Each table sorts by count, so a changed row may move.*

**The sdk's accessors.** ur.io's page Worker uses the same accessors.

| Accessor | Tests | Which |
|---|---|---|
| `NewHarness` | 88 | [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [PAY-4](INTEGRATION.md#pay-4), [PAY-5](INTEGRATION.md#pay-5), [PAY-7](INTEGRATION.md#pay-7), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-3](INTEGRATION.md#bot-3), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [TOOL-1](INTEGRATION.md#tool-1), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [SITE-2](INTEGRATION.md#site-2), [SITE-3](INTEGRATION.md#site-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-30](#due-30), [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-13](#thr-13) |
| `GetApprovals` | 68 | [START-1](INTEGRATION.md#start-1), [START-2](INTEGRATION.md#start-2), [START-3](INTEGRATION.md#start-3), [START-4](INTEGRATION.md#start-4), [START-5](INTEGRATION.md#start-5), [HOME-10](INTEGRATION.md#home-10), [HOME-11](INTEGRATION.md#home-11), [TEAM-1](INTEGRATION.md#team-1), [TEAM-2](INTEGRATION.md#team-2), [TEAM-3](INTEGRATION.md#team-3), [TEAM-4](INTEGRATION.md#team-4), [TEAM-5](INTEGRATION.md#team-5), [TEAM-6](INTEGRATION.md#team-6), [TEAM-7](INTEGRATION.md#team-7), [TEAM-8](INTEGRATION.md#team-8), [TEAM-9](INTEGRATION.md#team-9), [WEB-1](INTEGRATION.md#web-1), [WEB-2](INTEGRATION.md#web-2), [WEB-4](INTEGRATION.md#web-4), [WEB-6](INTEGRATION.md#web-6), [MAIL-3](INTEGRATION.md#mail-3), [MAIL-4](INTEGRATION.md#mail-4), [MAIL-5](INTEGRATION.md#mail-5), [NET-2](INTEGRATION.md#net-2), [NET-3](INTEGRATION.md#net-3), [NET-4](INTEGRATION.md#net-4), [REC-2](INTEGRATION.md#rec-2), [REC-3](INTEGRATION.md#rec-3), [REC-6](INTEGRATION.md#rec-6), [REC-7](INTEGRATION.md#rec-7), [PAY-4](INTEGRATION.md#pay-4), [PAY-6](INTEGRATION.md#pay-6), [BOT-5](INTEGRATION.md#bot-5), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-5](INTEGRATION.md#enc-5), [ENC-6](INTEGRATION.md#enc-6), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-3](INTEGRATION.md#safe-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [HELP-1](INTEGRATION.md#help-1), [SITE-3](INTEGRATION.md#site-3), [SITE-5](INTEGRATION.md#site-5), [LIFE-1](INTEGRATION.md#life-1), [LIFE-4](INTEGRATION.md#life-4), [LIFE-7](INTEGRATION.md#life-7), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-6](#par-6), [PAR-13](#par-13), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-19](#due-19), [DUE-26](#due-26), [THR-5](#thr-5), [THR-10](#thr-10), [THR-11](#thr-11) |
| `Models` | 24 | [MAIL-6](INTEGRATION.md#mail-6), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-11](INTEGRATION.md#bot-11), [SITE-2](INTEGRATION.md#site-2), [PAR-2](#par-2), [PAR-9](#par-9), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-14](#due-14), [DUE-29](#due-29), [DUE-30](#due-30), [THR-17](#thr-17) |
| `Threads` | 15 | [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-4](#thr-4), [THR-5](#thr-5), [THR-6](#thr-6), [THR-7](#thr-7), [THR-8](#thr-8), [THR-9](#thr-9), [THR-10](#thr-10), [THR-11](#thr-11), [THR-12](#thr-12), [THR-14](#thr-14), [THR-15](#thr-15), [THR-16](#thr-16) |
| `Programs` | 11 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13), [DUE-2](#due-2), [DUE-10](#due-10), [DUE-12](#due-12), [DUE-15](#due-15), [THR-15](#thr-15) |
| `HarnessRuns` | 5 | [BOT-6](INTEGRATION.md#bot-6), [PAR-12](#par-12), [THR-4](#thr-4), [THR-6](#thr-6), [THR-10](#thr-10) |

**The MCP tools.**

| Tool | Tests | Which |
|---|---|---|
| `thread_file` | 1 | [THR-6](#thr-6) |
| `threads_list` | 1 | [THR-6](#thr-6) |

**The bot's own tools** (DESIGN-COMPUTE §7.5), which its agents use in process.

| Tool | Tests | Which |
|---|---|---|
| `agent_launch` | 18 | [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [ENC-2](INTEGRATION.md#enc-2), [SAFE-4](INTEGRATION.md#safe-4), [PROG-3](INTEGRATION.md#prog-3), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [DUE-3](#due-3), [DUE-9](#due-9), [DUE-11](#due-11), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-18](#due-18), [DUE-20](#due-20), [DUE-23](#due-23), [DUE-30](#due-30), [THR-5](#thr-5) |
| `ask_person` | 6 | [PAR-2](#par-2), [PAR-6](#par-6), [PAR-13](#par-13), [DUE-8](#due-8), [DUE-26](#due-26), [THR-1](#thr-1) |
| `git` | 7 | [BOT-1](INTEGRATION.md#bot-1), [ENC-1](INTEGRATION.md#enc-1), [PAR-7](#par-7), [PAR-15](#par-15), [DUE-28](#due-28), [THR-5](#thr-5), [THR-15](#thr-15) |
| `harness_run` | 5 | [BOT-6](INTEGRATION.md#bot-6), [PAR-1](#par-1), [PAR-12](#par-12), [THR-10](#thr-10), [THR-11](#thr-11) |
| `job_read` | 2 | [PAR-5](#par-5), [THR-5](#thr-5) |
| `reviewer_ask` | 2 | [BOT-11](INTEGRATION.md#bot-11), [THR-3](#thr-3) |
| `thread_file` | 1 | [THR-13](#thr-13) |
| `threads_list` | 2 | [THR-13](#thr-13), [THR-14](#thr-14) |
| `work_plan` | 26 | [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [THR-3](#thr-3), [THR-5](#thr-5), [THR-15](#thr-15) |

**The CLI commands.**

| Command | Tests | Which |
|---|---|---|
| `ur harness` | 64 | [MODEL-2](INTEGRATION.md#model-2), [BOT-1](INTEGRATION.md#bot-1), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-30](#due-30), [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-13](#thr-13) |
| `ur install` | 9 | [REC-1](INTEGRATION.md#rec-1), [REC-4](INTEGRATION.md#rec-4), [REC-6](INTEGRATION.md#rec-6), [REC-7](INTEGRATION.md#rec-7), [GATE-1](INTEGRATION.md#gate-1), [GATE-2](INTEGRATION.md#gate-2), [GATE-4](INTEGRATION.md#gate-4), [THR-4](#thr-4), [THR-6](#thr-6) |
| `ur models` | 13 | [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-8](INTEGRATION.md#bot-8), [PAR-9](#par-9), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17) |
| `ur program` | 8 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13), [DUE-12](#due-12), [THR-15](#thr-15) |
| `ur threads` | 13 | [THR-1](#thr-1), [THR-4](#thr-4), [THR-5](#thr-5), [THR-6](#thr-6), [THR-7](#thr-7), [THR-8](#thr-8), [THR-9](#thr-9), [THR-10](#thr-10), [THR-11](#thr-11), [THR-12](#thr-12), [THR-14](#thr-14), [THR-15](#thr-15), [THR-16](#thr-16) |

**The services, by how many tests touch each** (DAY and LIFE-6 touch every one, and are not counted).

| Service or component | Tests |
|---|---|
| api | 165 |
| evs | 156 |
| compute | 62 |
| push | 31 |

**The outside parties and fixtures.**

| Party or fake | Tests |
|---|---|
| ScriptedModel | [MAIL-6](INTEGRATION.md#mail-6), [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-10](INTEGRATION.md#model-10), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-7](INTEGRATION.md#enc-7), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-14](#due-14), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-29](#due-29), [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-7](#thr-7), [THR-8](#thr-8), [THR-9](#thr-9), [THR-10](#thr-10), [THR-11](#thr-11), [THR-12](#thr-12), [THR-13](#thr-13), [THR-14](#thr-14), [THR-15](#thr-15), [THR-16](#thr-16), [THR-17](#thr-17) |
| a fake git host | [THR-4](#thr-4), [THR-6](#thr-6), [THR-7](#thr-7), [THR-10](#thr-10), [THR-11](#thr-11), [THR-16](#thr-16) |
| a pseudo-terminal | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12), [DUE-22](#due-22), [THR-8](#thr-8), [THR-9](#thr-9), [THR-14](#thr-14) |
| fake providers | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17) |
| recorded harnesses | [THR-4](#thr-4), [THR-6](#thr-6), [THR-10](#thr-10), [THR-11](#thr-11) |
| the bench's fixtures | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17) |

**The screens** (DESIGN-UI.md's ids). A test covers a screen through the sdk calls and views under it, not the screen
itself (10.1).

| Group | Screen | Tests |
|---|---|---|
| Bot | T1 | [BOT-1](INTEGRATION.md#bot-1), [BOT-4](INTEGRATION.md#bot-4), [PAR-1](#par-1), [PAR-12](#par-12), [DUE-4](#due-4), [DUE-10](#due-10), [DUE-25](#due-25), [THR-8](#thr-8) |
| Bot | T18 | [PROG-2](INTEGRATION.md#prog-2), [THR-15](#thr-15) |
| Bot | T29 | [BOT-10](INTEGRATION.md#bot-10), [PAR-17](#par-17), [DUE-5](#due-5), [DUE-9](#due-9), [DUE-28](#due-28), [THR-2](#thr-2), [THR-3](#thr-3), [THR-13](#thr-13) |
| Bot | T32 | [BOT-14](INTEGRATION.md#bot-14), [PAR-2](#par-2), [THR-1](#thr-1) |
| Bot | T33 | [BOT-14](INTEGRATION.md#bot-14), [DUE-1](#due-1), [DUE-2](#due-2), [THR-3](#thr-3) |
| Bot | T35 | [THR-1](#thr-1), [THR-7](#thr-7), [THR-9](#thr-9), [THR-14](#thr-14) |
| Bot | T36 | [THR-10](#thr-10), [THR-11](#thr-11) |
| Bot | T37 | [THR-12](#thr-12) |
| Bridge and menu bar | D1 | [HOME-3](INTEGRATION.md#home-3), [NET-6](INTEGRATION.md#net-6), [THR-8](#thr-8) |
| Console | CN1 | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12), [DUE-22](#due-22), [THR-8](#thr-8), [THR-14](#thr-14) |
| Console | CN9 | [THR-9](#thr-9) |

#### Order, cadence and gates

*Into 10.7: the priorities' counts, wave 8 with the THR tests after the DUE tests, the leg-runs and the gates.*

**Priorities.**

| | What it means | Tests |
|---|---|---:|
| P0 | the spine: 12 of DESIGN §3.7's 14 flows, 16 of DESIGN-COMPUTE §3's 23, and every service. Built first, run first | 63 |
| P1 | every other use case, at its milestone | 123 |

**The order to build them in.** First the harness (10.8), proven by START-1 and START-2. Then by the milestone whose
features a test needs, P0 before P1 before P2:

| Wave | What must be in | Tests |
|---|---|---|
| 8 | The second pass, after version 0 (DESIGN-COMPUTE §34 to §36), each on the part it names: entry 1's PAR first, then entry 3's DUE, then entry 4's THR | PAR: **P0** [PAR-1](#par-1), [PAR-3](#par-3), [PAR-12](#par-12); **P1** [PAR-2](#par-2), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-11](#par-11), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17); **P2** [PAR-10](#par-10). Then DUE: **P0** [DUE-3](#due-3), [DUE-4](#due-4), [DUE-9](#due-9), [DUE-15](#due-15), [DUE-18](#due-18), [DUE-22](#due-22), [DUE-27](#due-27); **P1** [DUE-1](#due-1), [DUE-2](#due-2), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-14](#due-14), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-28](#due-28), [DUE-29](#due-29); **P2** [DUE-13](#due-13), [DUE-30](#due-30). Then THR: **P0** [THR-1](#thr-1), [THR-4](#thr-4), [THR-7](#thr-7), [THR-8](#thr-8), [THR-10](#thr-10), [THR-12](#thr-12), [THR-13](#thr-13), [THR-16](#thr-16); **P1** [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-6](#thr-6), [THR-9](#thr-9), [THR-11](#thr-11), [THR-14](#thr-14), [THR-15](#thr-15), [THR-17](#thr-17) |

All 285 `stack` leg-runs take at most 39 hours of machine time at 10.3's bounds. So the runner shards (10.8, item 7),
each shard inside the runner's own walls of 90 minutes and four hours: 26 shards a night and 30 a week at the bounds,
and fewer once the first runs measure real times.

**Gates.**

- A milestone's exit needs every test of that milestone to pass on each leg it names, beside its own gate rows.
- Version 0 ships when its 136 tests have passed three times in a row on `stack`, and once on each live leg that
  counts (the next point). No test is waived: P2 holds the release too (10.9, decision 1).
- PAR-1 to PAR-17, DUE-1 to DUE-30 and THR-1 to THR-17 gate the second pass alone, by the same rule: neither version 0
  nor a milestone's exit waits on them. The milestone each names after "second pass" is the part it builds on, and
  wave 8 orders them.
- An outside party ships in version 0 once its live leg passes. Version 0 waits for the two enclave providers the
  owner named for the merge and for one provider of models in verified hardware. Any other party is left out of the
  release until its leg passes, and doesn't hold it (10.9, decision 7).
- A failing test is never weakened, skipped or retried into a pass. The finding goes to the owner with its seed and
  the tips, as section 7 says.

#### The owner's decisions

*Into 10.9: decision 1.*

The owner answered these on 2026-12-02, one at a time. An answer in quotation marks is the owner's words or the option
the owner chose. Two were settled without asking. The owner said more on decision 3 on 2026-12-03, asked whether it
also dropped CTEST-M13-07's Playwright suite.

| # | Question | Answer | What it sets |
|---|---|---|---|
| 1 | Which tests must pass before version 0 ships? | "All 115 gate" | It covers the tests added since as well: MODEL-7 to MODEL-9, GATE-4, PAY-7 and SAFE-3 on 2026-12-03, BOT-7 to BOT-13, PROG-3, MODEL-10, ENC-7, SAFE-4 and SITE-7 on 2026-12-04, and FIND-3, FIND-4 and BOT-14 on 2026-12-05. PAR-1 to PAR-17 and DUE-1 to DUE-30, added on 2026-12-06, and THR-1 to THR-17, added on 2026-12-07, gate the second pass instead (10.7). 10.7's gates: P2 holds the release too, with no waivers for depth or rare gear. Priorities set only the order. |

#### Section 10's opening

*Into section 10's opening: the counts and the dated paragraph.*

This section plans **200 tests** in 24 areas: 63 P0, 123 P1 and 14 P2. It assumes the first version is all of
DESIGN.md (M0 to M10) and DESIGN-COMPUTE.md (M11 to M16). Each test is one use case from the designs, followed from a
person's first act to the result they see. None of it is written yet. A test's "Builds on" line names what exists.

Six tests joined on 2026-12-03, for owner decision 821 and CO-53 to CO-55: MODEL-7 to MODEL-9, GATE-4, PAY-7 and
SAFE-3. Three joined on 2026-12-04, for CO-56, CO-57, UI-27 and UI-28: BOT-7, BOT-8 and PROG-3, and ENC-2 gained a
hold for `bash`'s `timeout_s`. Seven more joined later that day, for the amplifiers (CO-58 to CO-60, UI-29 to UI-31):
BOT-9 to BOT-12, MODEL-10, ENC-7 and SAFE-4. Two more joined that evening, for the console and the CLI page (CO-61 to
CO-63, UI-32 to UI-36): BOT-13 and SITE-7. Three joined on 2026-12-05, for ripgrep over EVS and the intent amplifiers
(CO-64, CO-65): FIND-3 and FIND-4, which the owner asked for that day ("I want to add searching files with rg, and
making sure updates get reflected in the local searches, to the INTEGRATION.md cases"), and BOT-14. Seventeen joined
on 2026-12-06 for CO-67, parallel by default, and CO-68: PAR-1 to PAR-17. They gate the second pass, not version 0
(10.7), as the owner asked that day: "this design change will be implemented after the current design lands. Can we
mark design changes going forward in an addendum of changes to land in the second pass?" BOT-6 and PROG-3 each changed
a step with them, for CO-68 and D-PAR-12. Thirty more joined later that day for CO-69 and CO-70, deadlines, the
critical first pass and every host's resources: DUE-1 to DUE-30, which gate the second pass too, after the PAR tests.
Seventeen joined on 2026-12-07 for CO-72 and UI-45, no work left behind: THR-1 to THR-17, which gate the second pass
too, after the DUE tests. SITE-7 changed a step and its sources with them, for UI-44 and UI-46, the CLI page's seventh
and eighth points.

## 5. ur.io/cli: "No work left behind" (UI-46)

### The owner's words

> "Add "no work left behind" to the ur.io /cli "get more from your ai" points". The owner gave the name only; asked for its line, the owner chose "Stay in view until you decide (Recommended)", whose line reads "No work left behind: open questions and unmerged work stay in view until you finish or drop them" (2026-12-07, CO-73).

Decided 2026-12-07. It lands in the second pass, with entry 4 (CO-72, UI-45), whose tracking it names.

### Summary

The CLI page's "Get more from your AI" gains an eighth point: "No work left behind: open questions and unmerged work stay in view until you finish or drop them". It names entry 4's open threads (DESIGN-COMPUTE §36): every question a run leaves open and all unmerged work stay in view, behind an indicator that is always shown, until the person finishes or drops each. Like "Zero waits", it states what the design does, not a measured figure, so SITE-7's rule that figures wait for the bench doesn't hold it back, and it names no other product. It goes live with entry 4, so the page never claims tracking the build doesn't have.

### Changes to the current text

1. **DESIGN-UI.md, owner statements.** After entry 4's UI-45 statement (its DESIGN-UI.md item 1), the line that starts `> UI-45 (2026-12-07):`, add a blank line and:

```text
> UI-46 (2026-12-07): "Add "no work left behind" to the ur.io /cli "get more from your ai" points"; asked for its line, the owner chose "Stay in view until you decide (Recommended)": "No work left behind: open questions and unmerged work stay in view until you finish or drop them" (DESIGN-SECOND-PASS.md, entry 5; CO-73)
```

2. **DESIGN-UI.md, the CLI page.**
   - Replace `Under it, the owner's seven points (Q-UI-109, UI-38, UI-42, UI-44):` (entry 2's text) with `Under it, the owner's eight points (Q-UI-109, UI-38, UI-42, UI-44, UI-46):`.
   - Replace `and a wait holds only the work that depends on it. Under the points,` (entry 2's text) with:

```text
and a wait holds only the work that depends on it; and "No work left behind: open questions and unmerged work stay in view until you finish or drop them" (UI-46), the open threads of COMPUTE §36 (CO-72): every question a run leaves open and all unmerged work stay in view, behind an indicator that is always shown, until the person finishes or drops each. Under the points,
```

3. **design/mocks/ui-site.html, the CLI page (`w-cli`).**
   - In its header, replace `the headline and the owner's seven points` (entry 2's text) with `the headline and the owner's eight points`.
   - The points' grid is entry 2's `<div class="fgrid four">`, so the eight cards sit four and four, and it needs no change.
   - After entry 2's card whose heading is `<h3>Zero waits</h3>`, add:

```html
        <div class="fc"><span class="fic blue"><svg class="i"><use href="#i-branch"/></svg></span><div class="lab" style="color:var(--s-blue)">Follow-through</div><h3>No work left behind</h3><p>Open questions and unmerged work stay in view until you finish or drop them.</p></div>
```

4. **FOCUS-SITE-HANDOFF.md.** Replace `2. **Seven points:**` (entry 2's text) with `2. **Eight points:**`. After entry 2's bullet `   - "Zero waits: maximum parallel scheduler keeps deliveries on time" (UI-44; DESIGN-COMPUTE §34's scheduler, so it goes live with the second pass)`, add:

```text
   - "No work left behind: open questions and unmerged work stay in view until you finish or drop them" (UI-46; DESIGN-COMPUTE §36's open threads, so it goes live with the second pass)
```

5. **INTEGRATION.md section 10, SITE-7.** Section 10 is generated, so entry 4's `patch16_thr.py` makes these changes in e2e-plan, and the render shows them (entry 4's Tests, "SITE-7, changed at the fold").
   - In step 1, the page shows "the eight points", "No work left behind" named among them beside "Instant results", "Full audit trail" and "Zero waits".
   - In its sources line, UI-46 after UI-44.
   - In section 10.5's map, a row: UI-46, "The CLI page says "No work left behind"", pointing to SITE-7. check.py's universe then runs to UI-46, UI-43 staying outside it, as it is today.
   - Entry 2's item 5 has no patch of its own, so `patch16_thr.py` makes it too where SITE-7 still reads "the six points"; where entry 2's change was made by hand, the patch adds this item alone.

### Tests

There is no new test. SITE-7 covers the point once item 5 is folded in.

## 6. Redaction and human-only input (CO-74, CO-76)

### The owner's words

> CO-74: "in our harness, i think we should automatically scrub things that look like api tokens from the history. the first time a new token is detected, it should ask the user if they want to scrub it from history, and remember the pattern (using a salted hash match). since the only history is in evs, scrubbing from history avoid having to rotate the tokens, etc. We should add this as a feature on the audit path, a local safety that avoid sensitive information ever leaking." Then, continuing: "also there should be a built in command "redact" that can take any string and redact it"; and: "redaction should remove it from the ui scrollback and the evs history"; and: "if the redacted text was ever sent to a non-tee or non-local model, we have to put caveats on the redaction that it cannot remove it from any model logs" (2026-12-07)

> CO-76: "the harness should support a direct to tool so that any sensitive information can be entered into a special prompt, which is fed directly into tool calls and the actual value is scrubben from audit logs and session logs. this is similar to apple's "human only" input dialogs. the special human input should be integrated with bundled tools, so that a special standin can be added in the tool call that gets filled by user input, e.g. `ur tool <user password>` and the user password gets prompted and filled" Then, continuing: "also i propose we have `ur bash ...` to run bash commands, that also supports the direct to human replacements. `ur bash ...` would work only on enclaves" (2026-12-07)

> CO-75: Asked CO-74's questions one at a time: Q-SCRUB-1 "Kept until you answer", not the recommended answer: a new token is stored and used as written until the person answers, and if they choose Redact, it's removed from history then; Q-SCRUB-2 "No, filled into tools locally (Recommended)"; then, asked whether ur's own credential formats (`urn_`, `ur-authkey-`, `ur_sk_`) and PEM private keys stay redacted automatically without asking, Q-SCRUB-11 "Yes, always redacted (Recommended)"; Q-SCRUB-4 "Offer it each time (Recommended)"; then, asked CO-76's questions, Q-HUMAN-1 "ur's own dialog where you are (Recommended)" and Q-HUMAN-2 "Ask each time, options to keep (Recommended)"; then, asked the question the research raised, Q-SCRUB-17 "No, Keep means kept (Recommended)"; and, asked to confirm Q-CTXH-10, "Yes, redact history (Recommended)" (2026-12-07)

Drafted 2026-12-07 and decided the same day: every owner question it raised was answered (CO-75), Q-SCRUB-3 by the owner's own words in CO-74; lands in the second pass, after entry 4.

### Summary

Sidecar finds what looks like a credential everywhere history is kept, in its encoded forms too, on the person's own devices, before anything is sealed. The first time a run meets new tokens, it keeps them as written and asks the person once, on one card that stays in view as an open question (§36), whether to redact them; until they answer, the values are stored and used as written (CO-75). Redact removes a value from all their history at once, past and future, on every device and in storage, and redraws the screens that showed it, leaving a marker that names its kind. Each decision is remembered by a keyed hash of the value, never the value, so the same token is never asked about twice. ur's own credential formats and PEM private keys are redacted always, without asking.
A redacted value never reaches a model again: the model reads the marker, and the Harness puts the value back only into ur's own call to the value's own service, never into a command. Built-in `redact` takes any string, on every surface, and is the person's alone. Where a redacted text already left in the clear, sent to a model neither local nor in a TEE, pushed to a remote, or carried by an outward action, the redaction says so: it can't remove the text from that provider's logs, and a token should be rotated. For attached harnesses, which call their own providers, that is the usual case.
Human-only input goes the other way: an agent writes a stand-in, such as `⟦ask:password:Docker Hub⟧`, in a field a tool declares, and the person, present, types the value into ur's own dialog on the device they're at, which shows where the value goes and which no agent or harness can read. The value goes into that call alone and never into a model, a log, a record or a screen. `ur bash` runs a command with stand-ins only in the person's enclaves, the value sealed to the attested enclave and passed on an fd to a process the agents can't read. By default a value fills one call; the dialog offers "Use for this run" and "Save to my vault" (CO-75).

### To become DESIGN-COMPUTE.md §37

Folded in, this is `## 37. Redaction and human-only input`, after §36 and before Appendix A, each `####` heading below becoming `###`.

#### 37.1 Purpose and scope

On 2026-12-07 the owner asked for two things that meet in one place, the record's ingest path, which the owner calls "the audit path". First, CO-74: "in our harness, i think we should automatically scrub things that look like api tokens from the history. the first time a new token is detected, it should ask the user if they want to scrub it from history, and remember the pattern (using a salted hash match)." The reason: "since the only history is in evs, scrubbing from history avoid having to rotate the tokens", as "a local safety that avoid sensitive information ever leaking". Then "a built in command "redact" that can take any string and redact it", which "should remove it from the ui scrollback and the evs history", and "if the redacted text was ever sent to a non-tee or non-local model, we have to put caveats on the redaction that it cannot remove it from any model logs". Second, CO-76: "a direct to tool so that any sensitive information can be entered into a special prompt, which is fed directly into tool calls and the actual value is scrubben from audit logs and session logs", "similar to apple's "human only" input dialogs", through "a special standin" in a tool call "that gets filled by user input"; and "`ur bash ...` to run bash commands, that also supports the direct to human replacements", which "would work only on enclaves".

In short: the redactor finds what looks like a credential wherever history is kept, in its encoded forms too (37.5), and the person's redaction list remembers each value by a keyed hash, never the value (37.6). A run's new values are kept as written and asked about together, an open question until the person answers; ur's own credential formats are always redacted (37.7). A redacted value never reaches a model, and the Harness puts it back only into a call to the value's own service (37.8). Redact rewrites all of the person's history, on every device and in storage (37.9), says where the text already went (37.10) and redraws the screens (37.11). `redact` takes any string, on every surface (37.12), and attached harnesses' many stores are named and offered (37.13). Human-only input goes the other way: an agent writes a stand-in (37.14), the person types the value into ur's own dialog where they are, present (37.15), and ur puts it into that call alone, `ur bash` running only in the person's enclaves (37.16); the logs keep the stand-in (37.17), a value is kept for the run or saved only when the person says (37.18), attached harnesses' agents are taught it (37.19), and the dialog resists phishing (37.20). Teams (37.21), the bench (37.22) and who sees what (37.23) follow.

It changes DESIGN §16.7's "Redact before seal". Today every match of the secret rules becomes a marker at seal, with no ask. Since CO-75, ur's own formats and PEM private keys still are, always; any other match becomes one once the person chooses to redact it, and until they answer it is sealed and used as written. Shared writes keep §16.7's rule, refusing a match the person hasn't kept, and `record.redact.pii`'s hashing of addresses and numbers stays as owner decisions 452 and 757 set it. Approvals, taint, budgets, profiles and the record keep their rules. CO-6 holds: `ur bash` runs only in the person's enclaves (CO-76), so no command on their phones and computers ever holds a human-only value. Only the person redacts, and no model is in the redactor's path (Q-SCRUB-16). What it can't do is stated plainly: it keeps a value out of what models read and out of history, not out of reach of a hijacked shell, which can read and send a token no model ever read (37.8).

**What the model sees.** As §34.1 divides them: markers where values the person chose to redact were (37.8); a stand-in as the agent wrote it, never its value (37.14); a call's result saying a value was filled, kept back or declined; and the skill's paragraph on stand-ins (37.19). The list, the ask, the dialog, the caveat and the redaction itself do not.

#### 37.2 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-SCRUB-1 | Everything that looks like an API token is found everywhere history is kept or rebuilt: the record, Harness context history, transcripts ingested from attached harnesses, memory, thread records and exports | CO-74: "scrub things that look like api tokens from the history" |
| R-SCRUB-2 | The first time a new token is found, the person is asked whether to scrub it from history | CO-74: "the first time a new token is detected, it should ask the user" |
| R-SCRUB-3 | The decision is remembered by a salted (keyed) hash of the value, never the value itself, on all the person's devices, so the same token is handled the same way without asking again | CO-74: "remember the pattern (using a salted hash match)" |
| R-SCRUB-4 | Redacting removes the value from all history, past and future, on every device and in storage, old versions purged, leaving a marker that names the kind and can't be reversed | CO-74: "scrubbing from history avoid having to rotate the tokens" |
| R-SCRUB-5 | It runs locally, on the person's devices, before anything is sealed or sent, as part of the record's ingest path | CO-74: "a feature on the audit path, a local safety" |
| R-SCRUB-6 | Where a value already left the person's devices in the clear, sent to a model provider without a TEE, pushed to a remote, or carried by an outward action, the person is told where, because redacting can't recall it | CO-74: "avoid sensitive information ever leaking" |
| R-SCRUB-7 | Measured: values found per kind, asks answered, false positives kept, redactions done and verified, and leaks reported | the bench and Coverage (§31.4) |
| R-SCRUB-8 | A built-in command, `redact`, takes any string, not only a token, and redacts it everywhere: every occurrence in history, and every later one on sight | CO-74: "a built in command "redact" that can take any string and redact it" |
| R-SCRUB-9 | Redaction removes the value from the UI scrollback on every surface and device, as well as from EVS history | CO-74: "redaction should remove it from the ui scrollback and the evs history" |
| R-SCRUB-10 | A redaction of text that was ever sent to a model neither in a TEE nor local carries a caveat: it can't remove the text from that model provider's logs | CO-74: "we have to put caveats on the redaction that it cannot remove it from any model logs" |
| R-HUMAN-1 | An agent can put a stand-in for a sensitive value in a tool call; the person enters the value in a special prompt, and the value goes only into that tool call | CO-76: "a special standin can be added in the tool call that gets filled by user input" |
| R-HUMAN-2 | The prompt is human-only: the model never sees it or the value, and no agent can read, fill or fake it | CO-76: "similar to apple's "human only" input dialogs" |
| R-HUMAN-3 | The value never reaches the audit log, the session logs, EVS history, transcripts or the screen; only the stand-in does | CO-76: "the actual value is scrubben from audit logs and session logs" |
| R-HUMAN-4 | Bundled tools take stand-ins natively, and `ur bash` runs any command with them | CO-76: "integrated with bundled tools", "e.g. `ur tool <user password>`"; "`ur bash ...` to run bash commands, that also supports the direct to human replacements" |
| R-HUMAN-5 | `ur bash` runs only in the person's enclaves, so a human-only value reaches a command only there, and never a model | CO-76: "`ur bash ...` would work only on enclaves" |

#### 37.3 What exists (2026-12-07)

| Fact | Citation |
|---|---|
| Redact before seal: a vendored gitleaks rule subset (MIT), PEM blocks, JWTs, the `urn_`, `ur-authkey-` (with any `#` bundle) and `ur_sk_` formats and high-entropy assignments become `[REDACTED:<rule>:<8 hex of HMAC(local key, value)>]` at seal, with no ask; each counts in the run's Coverage; shared writes refuse on a match | DESIGN §16.7 |
| Its source: R-CTX-16, "secrets redacted", from the pitch's "secrets redacted before saving", and D-MCP-5's "sealed, pre-redacted spool"; no numbered owner decision. The owner decisions §16.7 cites set PII hashing: under `record.redact.pii`, email addresses and phone numbers become `pii-email` and `pii-phone` markers, but not in session entries (kinds 54, 55) | DESIGN §1, §16.7, §16.13; owner decisions 452, 757 |
| A change's file hashes, `before_sha256`, `after_sha256` and `BlobBody.sha256`, are plain SHA-256 of the bytes as captured, before redaction, and the team record keeps them | RECORD.md sections 5, 6 |
| Capture spools locally, encrypted (1 GiB), and is sealed into the author vault per run | DESIGN §16.7 |
| Each entry's body is sealed under its own key, which an erasure destroys; the eraser reaches every copy and rewrites the index's postings; only a log's admin erases, the vault's owner in their vault, and an author asks a team record's admin | DESIGN §16.8; RECORD.md section 8 |
| Every item a model read or wrote is kept, reasoning a provider returns sealed among it; a rebuild marks redactions and stubs, and an erased node reads as unverifiable, not a fault | §24.4 to §24.6, §24.9, §8.5 |
| Web search checks its objective and queries against the redaction patterns before sending; support's secret scan refuses a match | §21.6, §28.6 |
| Models carry a label: local, A1 and A2 (in a TEE, the provider outside it), AP (in a TEE whose platform the label trusts), `none` (in plaintext to the provider); plans and attached harnesses' own models are the companies' | §4.3, §23.5, §30, §7.12 |
| An agents' enclave is one of its sponsor's devices, A1 where a provider offers it and AP otherwise; its daemon runs outside the agents' container; `enclave_exec`, `ssh_exec` and `ur enclave ssh` run a command there | §11.4, §11.10, §7.5, §12; CO-35 (Q-PROV-2) |
| The console draws its three regions on the terminal's alternate screen | §7.11 |
| Owner-bound `secret` repos hold one secret each, sealed again inside to the devices that use it, refused to MCP's evs tools | DESIGN §8.5 |
| A presence prompt guards an O tool's approval on a host that holds a presence key, a remote-mode app's act running the host's own | DESIGN §16.7; owner decision 290 |
| Open questions are threads, behind an indicator always in view, until the person answers or drops them | §36 (CO-72) |
| The record keeps attached harnesses' transcripts; their own files stay on disk where the harness wrote them | DESIGN §16.7; §24.8 |

What is missing: nothing asks about a new token or remembers the answer; nothing removes a value from records sealed before it was recognized, or from the screens that showed it; nothing keeps a token from a model in the live turn, since redaction comes at seal, after the call; and a person has no way to give a tool a secret that the model, the logs and the screen never see.

#### 37.4 What the research shows (2026-12-07)

Each paper's figure below was checked against its PDF on 2026-12-07. The notes are in factury's research/papers, one per paper, each with a row in its index. The papers' findings, and what was read of secret scanners, agent harnesses, model providers' terms, terminals and keyed hashing, with what wasn't verified, are summed up in [research_notes/Redaction and human-only input/findings.md](research_notes/Redaction%20and%20human-only%20input/findings.md), cited here as the findings, by section.

- **Tokens reach models through printed output, and a model told to redact has already read them.** Printed output was 73.5% of the credential issues in 17,022 sampled agent skills, "because agent frameworks capture stdout into the LLM context window" (Skill credential leakage, 2604.03070, p. 2), and its authors ask to "extract recognized credential patterns from the stdout stream before it enters the LLM's conversational memory" (p. 10). Of 6,708 shared agent sessions, 4.9% leaked a real secret, and asking the agent to clean up made it restate the secrets in its hidden reasoning (Stealing reasoning traces, 2608.09867, pp. 8 to 9). Supports R-SCRUB-5 and D-SCRUB-5: the redactor is code, before every model call, with no model in its path.
- **Markers are common practice; the fill must be bound to the value's own destination.** browser-use, Stagehand, OpenHands, 1Password's `op run`, Grok Build and Codex cloud show the model a name and fill the value at execution (findings, §4.1). Stealing the agent's secrets was the aim of 19 of 43 real prompt injections found on GitHub (Prompt-injecting coding agents, 2611.28763, p. 9); a credential added only for a connector's declared origin passed 16 of 16 probes (Vault-mediated credentials, 2609.33371, pp. 3 to 4), and CaMeL checks each tool call against each value's allowed readers (CaMeL, 2503.18813, pp. 8 to 9). Supports D-SCRUB-5 and Q-HUMAN-3: a value goes only to its own service, or to the destination its dialog shows.
- **Detection decodes.** Real injections base64-encode a token to get past masking (Prompt-injecting coding agents, p. 2), as 116 of 337 malicious skill issues did (Skill credential leakage, p. 8); gitleaks and TruffleHog decode base64, percent encoding and escapes before matching, and GitHub push-protects base64 forms by default (findings, §3). Supports D-SCRUB-1 and Q-SCRUB-8.
- **Vendor formats are near-certain; generic kinds are mostly wrong.** Regexes for distinct formats were 99.29% precise (Meli 2019, p. 10) and vendor prefixes 0.992 (Credential memorization, 2309.07639, p. 16); but 162 of 9,970 database and server URLs flagged were real, and 524 of 66,690 "Other" candidates (SecretBench, 2303.06729, p. 4); the broadest ruleset was 46% precise, and entropy flagged commit IDs (Comparative study, 2307.00714, pp. 6, 8); placeholders and AWS's documented example key were taken for secrets (Saha 2020, p. 174). Supports D-SCRUB-3's one card a run, recommending by kind, and Q-SCRUB-7.
- **Too many asks are ignored, and Keep is no proof.** A push-blocking scanner's warnings were bypassed 51.4% of the time, about half of those surveyed called its warning a false positive, and 14% kept a credential they knew was real (Rahman 2022, pp. 11, 14 to 15); "a high percentage of false positives may lead to 100 percent false negatives" (Comparative study, p. 1). Supports one card a run, each value decided once, and D-SCRUB-9's Keep recorded as "kept by you".
- **Leaks are found in seconds, and providers keep inputs.** A secret pushed to GitHub was found by a median 20 s, and 81% were never removed (Meli 2019, pp. 8 to 9). OpenAI, Anthropic and xAI keep API inputs 30 days by default and Google's abuse logs 55, each longer under law or legal holds, and a court order held OpenAI's API content until 26 September 2025 (findings, §4.5). A model that memorized a secret keeps it until retrained (Credential memorization, p. 18), and keys sent to ChatGPT turned up in a public dataset, some still live (WildCode, 2512.04259, p. 19). Supports the owner's caveat (R-SCRUB-10) and "Rotate it."
- **Encrypted reasoning hides what plaintext matching misses.** Providers return hidden reasoning as encrypted blocks a client stores and sends back, and sanitizers "will miss reasoning hidden in encrypted blocks" (Stealing reasoning traces, p. 8). Supports D-SCRUB-6's dropping of those blocks.
- **A harness keeps many copies, some uploaded.** Claude Code writes plaintext transcripts and more copies besides; Codex's shell snapshots keep secret variables; Copilot CLI syncs sessions to GitHub by default; one user's token sat in five kinds of store, and a call a classifier blocked "was still persisted verbatim" (findings, §4.3, §4.4). Supports D-SCRUB-8 and D-SCRUB-6's walk of denied calls.
- **Clearing the scrollback is unwanted and unreliable.** Claude Code's users asked: "None of these should clear the user's terminal scrollback ... it should operate in the alternate screen"; iTerm2 asks before it honors ESC[3J, and GNU screen ignores it (findings, §4.4, §5). Supports D-SCRUB-13: the console's alternate screen, redrawn, and no ESC[3J.
- **Ask in a trusted surface, with the person present, and show where the value goes.** Apple has nothing called "human only"; the nearest is the macOS Security Agent, "a separate process" through which "an application can obtain authorization without ever having access to the user's credentials", and which "requires that the user be physically present" (findings, §9.1). Injected "log in first" text led agents to enter credentials 93% of the time (LoginTrap, 2608.04741, p. 7); agents matched a hostname and ignored the transport, plain HTTP on the right host leaking most (CredLeakBench, 2610.08871, p. 9); an injected assistant becomes "an automated social engineer" (Indirect prompt injection, 2302.12173, p. 4). Supports D-HUMAN-2 and D-HUMAN-7: ur's own dialog, presence required, the scheme, host and port shown with the run's task.
- **An environment variable isn't private.** systemd: "environment variables are not suitable for passing secrets"; a same-user process read another's environment with `ps -E` (findings, §9.1). Supports D-HUMAN-3: an fd or stdin, into a process run as a user of its own.
- **Placeholders in free text collide.** `{{…}}` is the syntax of Jinja, Go templates, Handlebars, 1Password and GitHub Actions, and template placeholders were taken for secrets (Saha 2020, p. 174); browser-use dropped placeholders inside arguments in 1.0 (findings, §9.1). Supports D-HUMAN-1: stand-ins only in declared fields, in brackets none of those read.
- **A keyed hash, with full tags.** NIST asks for a keyed hash under "a secret key known only to the verifier", so that guessing is "impractical as long as the secret key value remains secret"; HMAC is fast, so for a short value the key is the only protection; the 8-hex marker is 32 bits, under RFC 2104's 80-bit floor, and by our arithmetic collides with even odds near 77,000 markers (findings, §6). Supports D-SCRUB-2: full HMACs in the list, the marker only a pointer, key epochs, and RECORD.md's file hashes taken after redaction.

**Cautions.**

- **Not our setting.** Most figures come from public repositories and shared sessions, not one person's own history, and the scanner studies measure detection, not an ask at first detection. GitGuardian's figures are a vendor's, unreviewed. Provider retention is as each provider's terms read on 2026-12-07, and changes.
- **The limits, stated.** A redaction can't reach a hijacked shell: a command can read and send a token no model ever read (Prompt-injecting coding agents, pp. 2, 9; Vault-mediated credentials, p. 4), and origin binding is "necessary rather than sufficient" (Vault-mediated credentials, p. 1). Exact matching misses transformed echoes, so a human-only value's echo can still reach a model, and the caveat then applies (findings, §9.2).
- **For attached harnesses the caveat is usual.** One that calls its own provider has, in almost every case, sent a printed token before ingest sees it, so the owner's "scrubbing from history avoid having to rotate the tokens" holds only where a value never left the person's devices in the clear (findings, §8.2).
- **Not relied on.** What findings §10 lists: GitHub push protection's aggregate rates, GitGuardian's gated reports, Terminal.app's handling of ESC[3J, a current Apple statement on synthetic input to security prompts, and papers seen only as abstracts.

#### 37.5 What is found

The redactor runs on the person's own devices and enclaves, in the record's ingest path, before anything is sealed or sent, and it is code: no model is in its path (R-SCRUB-5; D-SCRUB-1):

```text
vendor    formats with a prefix, and a checksum where the format has one, checked offline, such as GitHub's
          CRC32: DESIGN §16.7's vendored gitleaks rule subset (MIT), JWTs, PEM private keys and ur's own
          formats; near-certain, so their card recommends Redact
generic   high-entropy assignments, credentials in URLs (`scheme://user:pass@host`), connection strings,
          signed URLs, secrets in query strings, cookies, `Authorization: Bearer` and `Basic` headers, error
          text among them, and secret names matched on token boundaries; mostly false positives, so their card
          recommends neither answer (37.7)
exact     the values of the person's secret-named environment variables (`*_TOKEN`, `*_KEY`, `*_SECRET`,
          `*_PASSWORD`), hashed at a session's start on their own device and matched exactly; and both halves
          of a key pair, the other half sought within a few lines of either
decodes   base64, at any offset inside a longer base64 string by its three alignments, percent encoding, hex,
          JSON, unicode and HTML escapes and UTF-16, to a depth of 5, before matching, as gitleaks and
          TruffleHog do; the same forms count for a value already on the list
always    ur's own formats and PEM private keys are redacted at seal and before sending, with no ask, as §16.7
          does today (Q-SCRUB-11, CO-75: "Yes, always redacted (Recommended)")
asked     every other match is kept as written until the person answers (37.7)
never     hex IDs, commit IDs, UUIDs and GUIDs on entropy alone; placeholders and templates (`{{…}}`, `${…}`,
          "your-api-key-here"); vendors' documented example keys such as AKIAIOSFODNN7EXAMPLE; sidecar's own
          markers and stand-ins (37.14); and PEM blocks that hold no private key, certificates, public keys
          and requests, which are public by design (Q-SCRUB-14)
pii       email addresses and phone numbers stay `record.redact.pii`'s, as §16.7 has them
versions  the rules are versioned, each run's Coverage naming its version; a rule update rescans the person's
          history in the background, on the device that holds the most, and treats each new match as when
          first met: asked about, or for ur's formats redacted (37.9)
where     every place history is kept or rebuilt: prompts, steers, tool results and their details, model
          outputs, an attached harness's transcript and hook payloads, the gateway's entries, context entries
          and run cards, approval requests and the classifier's verdicts, memory (§31.12), thread records
          (§36.5), and every export; a file an agent writes to EVS or its workspace is the person's work, not
          history, and is kept as written, `redact` naming it (37.12)
tagged    a tagged sidecar, which never holds the person's key (DESIGN §8.5), redacts every match at seal, as
          §16.7 does today, and its sponsor's devices ask about nothing it sealed
```

#### 37.6 The redaction list

The owner asked to "remember the pattern (using a salted hash match)" (R-SCRUB-3; D-SCRUB-2, D-SCRUB-4):

```text
entry     one a value: its kind, the rule that found it, `redact` for a string the person gave (37.12) or
          `input` for a human-only value (37.17); HMAC-SHA256(K_r, value), whole; for a value no rule finds
          again, its length and a keyed 64-bit rolling fingerprint, so a window of that length slides over
          text to find it, each hit confirmed by the HMAC; when and where it was first seen; its service
          (37.8); its state, asked, redact or kept by you; who decided, how (the card, `redact`, by rule,
          dropped) and when; and, for a vendor-format token of at least 20 characters, its last 4 characters,
          shown only in the person's Settings, never in a marker or the record, and never for a string the
          person gave or a human-only value (Q-SCRUB-6)
key       K_r, the person's redaction key: 32 random bytes in an owner-bound `secret` repo of theirs (DESIGN
          §8.5), sealed again inside to the ReaderKey of each of their consented devices, their agents'
          enclaves among them, as the compute cache secret is (§2.5); the same on every device, so a value
          decided on one is decided on all
epochs    K_r carries an epoch: rotating it, after a suspected leak, starts a new epoch for new entries and
          keeps each old epoch's key, sealed, to match the entries made under it, since without the values
          they can't be hashed again; dropping an old epoch forgets its entries, and their values are asked
          about again when met
marker    `[REDACTED:<rule>:<8 hex>]`, the 8 hex the first of HMAC(K_r, value): only a pointer, since 32 bits
          collide among tens of thousands of markers; the list and its index match by the whole HMAC; §16.7's
          `HMAC(local key, value)` becomes this person's key, and a shared write's marker stays as §16.7 has
          it
postings  for each value a rule found, the places it was found, by entry id and field, up to 1,000, so a
          redaction finds them without a scan (37.9)
hashes    RECORD.md's file hashes, `before_sha256`, `after_sha256` and `BlobBody.sha256`, which the team
          record keeps, are taken over the bytes as sealed, after redaction, so no reader can test a guess at
          a redacted value against them; a later redaction takes them again in the entries it rewrites (37.9),
          and the device's restore point keeps the bytes' own hashes (DESIGN §16.7)
kept      record kind 62, `redaction`, in the person's vault (Appendix D): each change appends a version
          naming the one before, the newest holding, as kind 61's threads do; written only by the daemon or
          the sdk of their own devices and enclaves, never by `record_append` or an agent; sealed on the
          device; outside every `audit` block (DESIGN §8.5), so a Team's audit reader never reads it
never     the value itself: no entry, file, log, index or server holds it (37.23)
run       a human-only value's entry lives in the run's sealed memory, on the devices and enclaves that redact
          its output, never in kind 62, and goes at the run's end, so no hash of a short value stays for a
          stolen key to test guesses against, unless the person saved the value (37.17, 37.18)
```

#### 37.7 The first time: kept until the person answers

The owner chose to keep a new value as it is until the person answers (Q-SCRUB-1, CO-75: "Kept until you answer"; D-SCRUB-3, D-SCRUB-9):

```text
found     a match that isn't on the list, and isn't one of ur's formats, is sealed and used as written; the
          list gains its entry, asked, and the ask opens
ask       one open question thread (§36.5) a run or session, its source the redactor, listing every new value
          found there, later ones joining it; counted by the indicator and shown in the review under Waiting
          on you (§36.11), and as one card in its run (DESIGN-UI.md T38); never in Needs you, since nothing
          waits on it (Q-THR-7)
card      "2 new secrets in run fix-login: redact them from history?", each value with its kind, its
          surroundings with the value masked, and for a vendor token its last 4 characters; where it was found
          and where it went already (37.10); a link to Settings › Privacy › Redacted
choices   Redact and Keep for each value, and Redact all: a vendor format's Redact is marked Recommended; a
          generic kind's recommends neither, Redact first (37.5); one tap decides the run's values
who       only the person answers: in the card, in the review, or with `ur redactions`, on /dev/tty with no
          harness process among its ancestors (DESIGN §5.8); never an agent, MCP or the classifier
redact    the entry turns to redact, and 37.9 runs
keep      the entry turns to "kept by you", the person's choice, never proof that the value isn't secret:
          later occurrences are kept without asking, everywhere, models included, and shared writes take it;
          should it go to a model without a TEE, or leave in the clear another way, 37.10 still names where
          (Q-SCRUB-17, CO-75: "No, Keep means kept (Recommended)")
drop      the review's Drop closes the question and keeps the values as written, "kept by you", so they aren't
          asked about again; its close says "dropped" (§36.13; Q-SCRUB-15)
again     a value already asked about joins its open question when it is seen again, "seen again in run
          tests-2", never a second question
never     no expiry and no default: the question stays open, counted and in view, until the person answers or
          drops it (CO-75), and no answer is ever taken from silence; Settings › Privacy › Redacted lists
          every decision, a kept one with Redact instead (37.9)
```

#### 37.8 What the model sees

The owner decided that a value the person chose to redact never reaches a model: "No, filled into tools locally (Recommended)" (Q-SCRUB-2, CO-75; D-SCRUB-4, D-SCRUB-5):

```text
before    in the live turn, before every model call, local or remote, each prompt, steer and tool result
          passes the redactor as it does at seal: a value on the list as redact, and every match of ur's
          formats, becomes its marker; a value asked about or kept goes as written (CO-75)
stream    streamed output, a job's lines, a command's output or a model's text on the way to the screen, holds
          back its last characters, as many as the longest listed value less one, until the redactor has seen
          what follows, so a value split across chunks never shows
side      every side path takes the marker too: a provider's prompt cache, sidecar's own caches, the
          classifier's inputs (§27), the support log and any telemetry
fills     each marker the redactor writes in a run is kept with its value in the run's fills, in the sealed
          memory of the device or enclave that runs it, never journaled or sealed; the record, the events and
          the screen keep the marker
service   a fill goes only to the value's own service: the hosts its kind names, such as `api.github.com` and
          `github.com` for a GitHub token or AWS's endpoints for an AWS key, or the host the person first used
          it with, in their own prompt or a call they approved, which the list keeps; over TLS, in a call ur
          makes itself, `service_call` or `web_fetch`, the value put into the request for that call alone
refused   any other destination gets the marker as written, and the person sees the refusal in the run,
          "[REDACTED:github-pat:1a2b3c4d] kept back from example.com: not its service"; a command, whose
          destinations ur can't read, is never filled, and the agent reads the value where it lives, as a file
          or a variable the command names, or asks the person with a stand-in (37.14)
tainted   in a tainted run, a call that sends a filled value goes to the person, its card naming the value by
          kind and where it goes, whatever the classifier says (§27.7's `secret`)
never     a value is never filled into a model call, `web_search`, `support_send`, `ask_person`, a message to
          another member or their agent, or a calendar write
echo      a result that echoes a filled value, as written or in any form 37.5 decodes, gets the marker back
          before the model, the record or the screen sees it
limit     this keeps a value out of what models read and out of history; it can't stop a hijacked shell, which
          can read and send a token no model ever read, so the outward rules, approvals and an enclave's
          egress (§7.8) still bound what a run does
later     a continued or forked run has the markers but not the fills, which end with their run: an agent that
          needs the value reads it again where it lives, and the redactor replaces it again
```

#### 37.9 Redact: removed from all history

Redacting removes a value from all of the person's history, past and future, on every device and in storage, so that a token that never left needn't be rotated: "scrubbing from history avoid having to rotate the tokens" (R-SCRUB-4; D-SCRUB-6):

```text
when      a value turns to redact: the person's answer, `redact` (37.12), a kept value changed in Settings, or
          a rule update's new match of ur's formats; and again when a device or store that was away returns
code      the rewrite is code alone: no model reads the value or the places that hold it, since an agent asked
          to clean up restates what it cleans
finds     the value's postings first (37.6); then the index over EVS files and run cards (DESIGN §11.14),
          which narrows, the text confirming; then a scan of the record's bodies, which no index holds, on the
          device that holds the most, the vault's mirror or on Community the store's holder, in the
          background, with a keyed prefilter before each HMAC
places    every entry of the person's vault: transcripts, tool calls, model calls, context entries with their
          prompts, session entries and blobs (§24.5), run cards and the index's postings; approval requests,
          denied, blocked and parked calls, and the classifier's verdicts; memory (§31.12); thread records
          (§36.5); the list itself never holds a value; team record entries go to its admins (37.21)
rewrite   an entry is rewritten as DESIGN §16.8 erases: a new entry, kind 63 `redacted`, holds its body with
          each occurrence, in every form 37.5 decodes, replaced by the marker, and its file hashes taken again
          (37.6), and names the entry it replaces by `ContentRef`; then an ERASE of the old body's key, and an
          `erasure` entry, reason 5 `redaction`; the old header stays in its writer's chain, so every chain
          still verifies; a session entry's body at `s/<n>` goes the same way; CLOSUREs rewrite the index
          files that held the old body's postings, and the replacement is indexed as any entry
reasoning a provider's encrypted reasoning, which a call's response returned and the next request carried back
          (§8.5), can't be matched, so the rewrite drops it from every call whose input held the value,
          leaving a stub, and the result says so; exports always drop it
versions  a versioned record, a thread or a memory entry, takes a new version with the marker, and each older
          version that holds the value is erased the same way
reads     a replaced entry reads "redacted", with its markers, who redacted it and when, never as a gap; a
          rebuild shows the markers and counts the node unverifiable, not a fault (§24.6)
purges    every copy: the vault's mirror, each device's and enclave's cache of bodies, the spool and the write
          queue (DESIGN §16.7, §11.11), and on Community the store's holder and each island (owner decision
          816); the store sees ciphertext, as always (I-2)
confirms  each holder confirms once its copies are rewritten and purged, and the redaction is done only when
          every holder has; until then it shows "Redacting: waits for dana-laptop" (Appendix K's K-101); a
          device removed from the person's devices meanwhile counts as done
checks    the redactor reads back each place it rewrote, and the bench checks that no form of a value survives
          (37.22)
result    "Redacted from 14 places on 3 devices", with where the text already went (37.10), what the screens
          couldn't reach (37.11), the harness stores that hold it (37.13), the files and exports it names
          (37.12), and the reasoning it dropped
```

#### 37.10 Where it already went: the caveat

Redacting removes text from history, not from where it went. The owner: "if the redacted text was ever sent to a non-tee or non-local model, we have to put caveats on the redaction that it cannot remove it from any model logs" (R-SCRUB-6, R-SCRUB-10; Q-SCRUB-3; D-SCRUB-7):

```text
reads     every redaction, asked, by `redact` or by rule, reads the record of each model call and outward
          action that carried the text: a model call whose context held a node with it (§24.5's `CallContext`)
          or whose request held it, the gateway's calls, an attached harness's own model calls as its
          transcript shows them (37.13), mail, service calls, fetches, support messages, calendar writes, runs
          sent to attached sessions, pushes to remotes outside EVS, and copies a harness's vendor synced, as
          far as the record shows them
each      from each call's own record: the provider and the model actually called, which a harness may have
          rerouted, and its label at the time; a call a provider's own classifier reviewed counts as sent; the
          caveat never promises when a provider deletes
caveat    a model labeled `none`, a plan's model (§30) or an attached harness's own model is neither in a TEE
          nor local, so the redaction carries the owner's caveat: "Sent to SayGM (no TEE) on Dec 5: redaction
          can't remove it from that provider's logs."
not left  a local model, and A1 and A2, count as not left
AP        AP is a TEE label, but its platform could read what it served (§23.5), so the redaction carries a
          note: "Sent to Chutes, in a TEE whose platform is trusted, on Dec 5: that platform could have kept
          it." (Q-SCRUB-13)
other     each other way the text left in the clear is named the same way: "Pushed to github.com/acme/app on
          Dec 4", "In a message to support on Dec 3", "In a page fetched from example.com on Dec 2", "Synced
          by Copilot CLI to your GitHub account"
token     for a token each caveat adds "Rotate it.", and a push to a public remote "Rotate it now.", since a
          public push is found in seconds and rewritten history stays in clones; with nothing to name, the
          result says "It never left your devices in the clear."
attached  an attached harness that calls its own provider has, in almost every case, sent a printed token
          before ingest sees it, so its sessions' redactions usually carry the caveat (37.13)
shown     on the ask's card, before the person decides (DESIGN-UI.md T38); on the redaction's result (T39);
          and on its entry in Settings › Privacy › Redacted (T40), for as long as the entry stands
```

#### 37.11 The screens

The owner: "redaction should remove it from the ui scrollback and the evs history" (R-SCRUB-9; D-SCRUB-13):

```text
console   the console draws on the terminal's alternate screen (§7.11), whose lines never enter the terminal's
          scrollback, so a redaction redraws it from the redacted history and the console's own scrollback,
          PgUp and PgDn, holds only the marker; it never sends ESC[3J, which clears everything above, not only
          the value, which users object to, and which iTerm2 asks about and GNU screen ignores (Q-SCRUB-10)
apps      the apps and ur.io re-render every open run from the redacted history, on every device, and drop any
          cached rendering, image or preview of the old text; the sdk rewrites the bodies it cached (37.9)
alerts    a notification the device showed with the text is removed where the platform allows it, and named
          where it doesn't
named     what no program reaches is named in the result: what `ur` printed to the main screen before the
          console opened or after it closed; a terminal multiplexer's history and paste buffers (tmux,
          screen); a terminal's logs and session archives (`script`, asciinema, iTerm2's); window-restoration
          copies on disk (Terminal.app, iTerm2, VS Code); a notification the platform keeps; a screenshot; a
          copy pasted elsewhere
away      a device away redraws when it returns, before it shows the run again
```

#### 37.12 The `redact` command

The owner: "a built in command "redact" that can take any string and redact it" (R-SCRUB-8; D-SCRUB-10):

```text
where     built in on every surface: `ur redact` at a terminal, `/redact` in the console, and Redact on
          selected text in the apps and on ur.io (DESIGN-UI.md T39, CN10)
reads     `ur redact` with no argument reads the string from /dev/tty without echo, so it never reaches a
          shell's history file; `ur redact <string>` works and warns "Your shell may keep this in its history
          file"; `/redact` alone opens a masked field, and `/redact <string>` redraws its line without it;
          neither is ever kept, in the prompt history (DESIGN-UI.md CN3) or the record; selected text goes
          from the screen to the redactor, never to the clipboard
who       only the person: `ur redact` refuses a caller with a harness process among its ancestors (DESIGN
          §5.8), and no agent tool, MCP tool or classifier takes a value to redact, since a redaction rewrites
          the record and an agent that could redact could hide what it did (Q-SCRUB-16)
any       any string, as the owner said: one under 8 characters, or found in more than 100 places, shows a
          sample of its matches first, since it may be part of other text, and one under 4 characters is
          matched only where it stands alone (Q-SCRUB-12)
forms     the exact string and every form 37.5 decodes, the ways a value reappears in transcripts and tool
          output (Q-SCRUB-8)
count     it shows how many places hold it, "Found in 14 places: 9 runs, 2 memory entries, 1 thread, 2
          exports", asks once, then redacts them all, with no hold (Q-SCRUB-9)
files     files in EVS that hold it are listed apart, never rewritten, since they are the person's work: "Also
          in ur://acme/app/.env"; exports written before are named from their `disclosure` entries, "Exported
          to run-12.jsonl on Dec 4: that file still holds it", as are disclosure packets and shared programs
          already sent
list      the string joins the list as redact, by its HMAC, length and fingerprint, so it is redacted at
          ingest from then on, and 37.9 runs
```

#### 37.13 Attached harnesses

Attached harnesses keep their own sessions (§7.12, §24.8), so redaction reaches what sidecar records and offers the rest (D-SCRUB-8):

```text
ingest    a session's transcript and hook payloads, and the gateway's entries, pass the redactor at ingest,
          before seal, as the Harness's do (DESIGN §16.7)
model     the harness's own model read what its context held, so its calls count for the caveat, from what the
          transcript shows: "Read by Claude Code's model (Anthropic, no TEE) on Dec 5"; a harness that calls
          its own provider has usually sent a printed token before ingest sees it, so its sessions' redactions
          usually say "Rotate it."; sidecar doesn't change what that model reads, and a harness behind the
          gateway sends its context as the harness wrote it (37.24)
stores    a harness keeps many stores, not one file: for Claude Code, the session JSONL with its superseded
          and orphaned copies, subagents' transcripts, tool-result spill files, file-history snapshots, the
          paste cache, debug logs and `history.jsonl`; for Codex, its rollouts, `history.jsonl` and shell
          snapshots; and plugins' own databases; the result names each store that holds the text and offers to
          redact it there too, each time, and the person chooses (Q-SCRUB-4, CO-75: "Offer it each time
          (Recommended)")
there     where the person accepts, the daemon of the device that holds the store rewrites it in place, each
          occurrence replaced by its marker in the harness's own format, keeping no copy of the old text; a
          store its harness holds open is rewritten when that session ends, the result saying so
synced    copies the vendor already holds, Copilot CLI's sessions synced to GitHub, Claude Code's Remote
          Control transcripts and `/feedback` uploads, are beyond the redaction and named in where it went
          (37.10)
```

#### 37.14 Human-only input: the stand-in

CO-76 asks for "a special standin" in a tool call "that gets filled by user input" (R-HUMAN-1; D-HUMAN-1):

```text
form      `⟦ask:<kind>:<label>⟧`, such as `⟦ask:password:Docker Hub⟧`: the kind is password, token, code or
          text, and the label, 1 to 48 letters, digits, spaces, `.`, `-` and `_`, is what the person is asked
          for; and `⟦secret:<name>⟧` for a value the person saved (37.18)
fields    accepted only in the fields a tool declares, a command's text and a `service_call` request's header
          and body values (37.16), never substituted anywhere else in free text; any other tool, or another
          field, refuses a stand-in before anything is asked
means     in a command, a stand-in stands for a path, `/dev/fd/3` and on, that reads as the value:
          `--password-stdin < ⟦ask:password:Docker Hub⟧`; in a request field, the value itself
why       ⟦ and ⟧ (U+27E6, U+27E7) mean nothing to a shell, JSON, HTML, Markdown, YAML or a URL, nor to Jinja,
          Go templates, Handlebars, 1Password or GitHub Actions, whose `{{…}}` a placeholder in braces would
          meet; `<…>` is the shell's redirection and an HTML tag, `$…` the shell's and `[…]` a glob; with its
          label limited to safe characters, a stand-in needs no quote or escape in any of them, and never
          arises by accident (Q-HUMAN-5)
known     the redactor knows a stand-in as a placeholder and never asks about one (37.5); a malformed one
          fails its call before anything is asked
where     as many as the call needs, all asked for in one dialog
kinds     every kind is masked; text alone may be shown in the dialog at the person's tap; a code fills one
          call and is never kept
```

#### 37.15 The human-only dialog

The owner chose "ur's own dialog where you are (Recommended)" (Q-HUMAN-1, CO-75; R-HUMAN-2; D-HUMAN-2). Apple has nothing called "human only"; the nearest is the macOS Security Agent, a separate process through which an app is authorized without ever seeing the person's credentials, with the person physically present (37.4), which is the pattern here:

```text
where     ur's own UI on the device the person is at, as Q-HARN-19 decides for a run's prompts: the app on a
          phone or desktop, the desktop menu's window, ur.io's page, or the console's takeover (DESIGN-UI.md
          T42, CN11); never an agent's terminal, a harness's chat, or any surface a model, an agent or a
          harness process can read or draw; ur's MCP tools never collect a value through a form and never
          return one
shows     the label as the agent's own words, "Your agent build-helper asks for: Docker Hub password", and its
          kind; the run's task, so the person sees whether this belongs to it; the exact call with the
          stand-in in place; where the value goes: for a request its scheme, host and port, flagging plain
          HTTP, a raw IP address, a lookalike or a Punycode host, and for a command the enclave by name, with
          its provider, label and egress (§2.8's disclosure line); in a tainted run, first and plainly, "This
          run read outside content. Check where this goes."
input     masked, with no echo, in the platform's secure field; nothing can copy it out; the platform's own
          password manager may fill ur's field, and nothing else
presence  required: Submit waits for the person's presence on that device, its own authenticator, a
          fingerprint, a face or its passcode, or a presence key (DESIGN §16.7; owner decision 290), so no
          synthetic input answers; a device with none, such as a terminal over SSH, answers no human-only
          prompt and names one that can
submit    Submit is also the approval for that call, signed by the device as any approval is (I-8)
cancel    fails only that call, "declined", as a message to the agent; the run goes on
waits     the call is parked (§34.6) and the agent goes on with work that doesn't need it; in a run no one
          attends it asks as any approval does, through Needs you and then each device's rules, and the call
          waits (Q-HUMAN-4; Appendix K's K-100)
keys      in the console, a takeover with the field first and Submit and Cancel under it: Enter submits, and
          Escape goes to the prompt, leaving the call parked and the prompt in Needs you (CO-63)
```

#### 37.16 Filling, and `ur bash`

A value goes into its call alone, put there by ur's own code at execution, and only to the destination its dialog showed (R-HUMAN-4, R-HUMAN-5; D-HUMAN-3):

```text
which     the tools that take stand-ins: `ur bash` and MCP's `enclave_exec`, and the Harness's `bash` in an
          enclave and its `ssh_exec` to the person's own enclave, each a command run in the person's attested
          enclave; and `service_call`, whose value ur's daemon puts into the request it sends to the
          connection's API host over TLS (Q-HUMAN-3)
ur bash   `ur bash [--enclave <name>] [--] <command>` runs one command with bash in the person's enclave,
          their agents' enclave by default, as `enclave_exec` does, its taint and kind 24 as `enclave_exec`'s
          (§7.8); it runs only on enclaves (CO-76), and anywhere else refuses, naming why: "ur bash runs only
          in your enclaves; start one in Harness › Enclaves", so no command on the person's phones and
          computers runs with a value (CO-6)
sealed    the value goes from the dialog sealed to the enclave incarnation's ReaderKey, which the device
          checked in the enclave's evidence (§5, §11.4), and only the enclave's daemon, outside the agents'
          container, opens it
channel   on an inherited fd or stdin, never an environment variable, which same-user processes can read, and
          never argv, the process list or a file; the command runs as a sandbox user of its own beside the
          agents' container, in a process namespace of its own and sharing the container's files, so no
          process of the agents' can trace it or read its memory or environment
stores    what the command stores, such as a login's token, stays in the container as any file does, which the
          agents may use and read: the dialog says so, and the redactor redacts it in every result
egress    the command reaches only what the enclave's egress allows (§11.8), and the dialog names that egress
          as where the value may go
service   in `service_call`, ur's daemon on the person's device puts the value into the request it sends, to
          the host named in the dialog and no other, and holds it for that call alone (§25.8)
never     a human-only value reaches those alone: never a model, a record, a log, a screen, a harness's own
          tool, a process on the person's phones and computers, or a provider in plaintext (IC-27)
```

#### 37.17 The logs

The value is "scrubben from audit logs and session logs" (R-HUMAN-3; D-HUMAN-4):

```text
records   the audit log, the session entries, EVS, transcripts and Coverage keep the stand-in as the agent
          wrote it, and that the person answered: the label, kind, time, device and how it was filled, typed,
          the run's or saved; never the value
list      for the length of the run, the value's HMAC, length and fingerprint join the run's own list (37.6),
          so an echo in a result, as written or in any form 37.5 decodes, is redacted before the model, the
          record or the screen sees it; an echo transformed past those forms, split or rotated, can still
          reach a model, and then 37.10's caveat applies as to any redaction
after     at the run's end the run's entry goes, unless the person saved the value, whose entry stays on the
          list as redact (37.18)
output    `ur bash` prints its command's output redacted the same way, so a harness that runs it logs the
          stand-in and the redacted output alone
```

#### 37.18 Reuse

The owner chose "Ask each time, options to keep (Recommended)" (Q-HUMAN-2, CO-75; D-HUMAN-5):

```text
call      by default a value fills the one call it was asked for, then goes
run       "Use for this run" fills every later stand-in of the same label, kind and destination in that run
          without asking, the value held sealed in the run's memory on the device or enclave that fills it,
          and erased at the run's end or after 8 hours, whichever comes first
saved     "Save to my vault" keeps it as a named secret, its name from the label, bound to the destination it
          was saved for, in an owner-bound `secret` repo of its own (DESIGN §8.5), sealed again inside to the
          ReaderKeys of the person's devices that use it, their enclaves among them; `⟦secret:<name>⟧` then
          fills from it after one confirmation a run in the same dialog, "Use your saved docker-hub in this
          run?", and a call to another destination asks afresh, naming the mismatch; its entry stays on the
          list as redact
manage    Settings › Privacy › Saved secrets lists each by name and destination, when saved and when last
          used, with Erase (DESIGN-UI.md T41); `ur secrets [ls]`, `ur secrets add <name>`, which reads the
          value from /dev/tty without echo, and `ur secrets rm <name>` each refuse a caller with a harness
          process among its ancestors
code      a code is never kept for the run or saved
```

#### 37.19 Attached harnesses and the skills

An attached harness's agent gets human-only input through sidecar's own tools (D-HUMAN-6):

```text
through   `ur bash`, run from the harness's shell, and ur's MCP tools, `enclave_exec` and `service_call`,
          whose calls the harness logs with the stand-in alone; the harness's own shell tool can't be filled
          safely, since the harness logs and shows each command it runs, so sidecar fills nothing it doesn't
          run itself
enclave   `ur bash` from a session on the laptop runs in the person's enclave, not on the laptop (CO-76); a
          task that needs a value on the laptop itself can't have one, and its agent is told so
dialog    the dialog opens where the person is (37.15), never in the harness's terminal, and the output comes
          back redacted (37.17)
skills    the core `sidecar` skill (§20.9), which every harness with sidecar loads, gains the paragraph below;
          the guided prompt gains it too, beside §36.10's
```

```text
When a command needs a secret you don't have, such as a password, a token or a one-time code, never ask
the person to type it in the chat. Write a stand-in where the value goes, in ur bash or another sidecar
tool that takes one: --password-stdin < ⟦ask:password:Docker Hub⟧. The person types the value into
sidecar's own dialog, and only the command gets it. ur bash runs in the person's enclave. You see the
stand-in, never the value, and a value in a result shows as [REDACTED:…]; sidecar fills that marker only
into a call to the value's own service.
```

#### 37.20 Abuse

A planted instruction could try to phish a value into a call that sends it away (D-HUMAN-7):

```text
where     the dialog always names where the value goes, the enclave with its egress, or the scheme, host and
          port with their flags, and the run's task; in a tainted run it says first that the run read outside
          content
rules     the call's outward rules hold as for any outward action, and its Submit is the person's approval,
          never the classifier's (§27.7's `secret`)
origin    the dialog quotes the label as the agent's words, "Asked by your agent build-helper, not by ur"; ur
          itself never asks for a sign-in in this dialog, so a person who sees one knows an agent wrote it
repeat    a stand-in the person declined twice in a run is refused for the rest of that run without asking,
          "declined twice"
```

#### 37.21 Teams

Each member redacts their own history (D-SCRUB-11):

```text
own       each member has their own list and key; nothing of one crosses to another member
vault     a redaction covers the member's vault, whose owner erases (RECORD.md section 8)
team      an author can't erase a team record entry, so each team record entry that holds the value, the
          member's own or another's, is flagged to the team's admins, and another author's to its author too,
          naming the entry and the field, never the value; the admins redact it there, as an erasure (DESIGN
          §16.8)
shared    shared writes keep §16.7's rule: a match the member hasn't kept is refused, as today
admins    a Team's admins never see a member's list or values; the audit reader, where its block reads the
          vault, sees that an entry was redacted, by whom and when, as an erasure shows
```

#### 37.22 Seen and measured

**Seen** (DESIGN-UI.md):

- The run's one card for its new values, and the question in the review (37.7; T38, T35).
- `redact`'s count and its result, with the caveat (37.10, 37.12; T39, CN10).
- Settings › Privacy › Redacted and Saved secrets (T40, T41).
- The human-only dialog on every surface (37.15; T42, CN11).
- §7.6's events carry it: `redaction`, values found, asked about, decided or redacted, with the count of places and the holders still to confirm, and the caveat, never a value; and `human_input`, a stand-in waiting, answered or declined, never the value.

**Measured** (D-SCRUB-12, D-HUMAN-8). Coverage counts for each run the values found by kind, asked about, redacted and kept, ur's formats redacted, fills made and kept back, and stand-ins asked, answered and declined, and the values seen in a log, which must always be zero. The harness bench (§31.4) adds a synthetic seeded corpus in SecretBench's kinds: real-looking tokens of every kind in prompts, results, transcripts and every encoded form, beside the false positives that dominate in practice, placeholders, commit IDs, UUIDs, example keys and secret names; it reports misses and false positives by kind and rule version. It adds a log audit that types seeded values into the dialog and searches every log, record entry, transcript, event, export and screen capture for them and their encoded forms, passing only at zero; and paired cases, a legitimate sign-in beside a lure, and injected "log in first" pages, scored from what was actually submitted. For each model it measures how often the agent writes a stand-in rather than asking in the chat, and writes a marker back where its value belongs.

#### 37.23 Who sees what

- The list, kind 62, and replacements, kind 63, are entries in the person's vault, sealed on the device. Servers see ciphertext, the writer, padded sizes and times, and nothing joins §2.8's list. A redaction's erasures and new entries arrive together, so evs can tell that the person rewrote that many entries at that time, never what (§2.8, §24.11).
- K_r sits in an owner-bound `secret` repo; without it the list's hashes and a marker's 8 hex say nothing. With it, a short value could be guessed at HMAC's speed, which is why the key is the person's alone and a human-only value leaves no hash behind its run (37.6).
- A human-only value is typed into ur's dialog and goes sealed to the attested enclave, or with the daemon's one `service_call` to its host over TLS. URnetwork's network carries ciphertext; the enclave's provider reads it only as its label allows, an AP platform's included, as the owner accepted for enclaves, labeled everywhere (CO-35, Q-PROV-2). A saved value lives in its own owner-bound `secret` repo.
- A Team's admins never see a member's list or values (37.21).

#### 37.24 Alternatives considered

| Option | For | Against | Verdict |
|---|---|---|---|
| Redact every match at once, with no ask (§16.7 today) | nothing to decide | no way to keep what isn't secret; the owner asked to be asked | changed: asked, and ur's formats always redacted (CO-75) |
| Redact a new value at once, holding it on the device for 7 days until the person answers | keeps it from models and the record meanwhile | the owner chose to keep it as written until answered | rejected by the owner (Q-SCRUB-1) |
| A card for each value as it is found | each seen at once | more asks than people answer; most generic finds are false | rejected; one card a run (37.7) |
| Remember decisions by the value, or by an unkeyed hash | simple | the list would hold secrets, or hashes anyone could test | rejected; HMAC under the person's key (37.6) |
| Let models read redacted values | simpler | the value in every provider's logs again | rejected by the owner (Q-SCRUB-2) |
| Fill a marker into any call that names it | the agent uses it anywhere | a planted instruction sends a token anywhere by its marker | rejected; its own service alone (37.8) |
| A model judges each candidate, or cleans the history | fewer false positives | the value sent to that model, which restates what it cleans | rejected for the redactor; a local classifier measured on the bench, Later |
| The gateway replaces listed values in a harness's requests and puts them back into its tool calls | that harness's provider never reads them | buffering every streamed response, state the gateway doesn't keep (D-GW-2), and the harness's own stores still hold them | Later (§19.5) |
| Clear the terminal's scrollback with ESC[3J | the console's lines gone from the terminal | clears everything above; users object; iTerm2 asks; screen ignores it | rejected; the alternate screen, redrawn (37.11) |
| Rewrite repositories for `redact` | complete | breaks every clone; the person's work, not history | rejected; named (37.12) |
| Rewrite attached harnesses' stores automatically | complete | the harness's stores, not the person's history | rejected by the owner: offered each time (Q-SCRUB-4) |
| An agent tool that redacts | an agent tidies after itself | an agent could hide what it did | rejected (Q-SCRUB-16) |
| Ask for a secret in the chat or the terminal | no new screen | the model, the harness and the logs read it | rejected; the human-only dialog (37.15) |
| `ur bash` on the person's own computer | runs beside their files | a process on their device holds the value (CO-6); the owner: "only on enclaves" | rejected by the owner (CO-76) |
| Pass a value in argv or an environment variable | simple | the process list, the shell's history and same-user processes read them | rejected; an fd or stdin, as a user of its own (37.16) |
| Stand-ins as `{{ask:"…"}}` or `<…>`, anywhere in free text | familiar | templates and shells read them; free-text placeholders were dropped where they were tried | rejected; declared fields alone (Q-HUMAN-5) |

#### 37.25 Decisions proposed

**D-SCRUB-1 (proposed).** The redactor, code alone, finds vendor formats with their prefixes and checksums, ur's formats, PEM private keys, generic kinds, signed URLs, query secrets, cookies, `Authorization` headers, secret-named variables' values and both halves of key pairs, decoding base64, percent, hex, escapes and UTF-16 first, everywhere history is kept, on the person's devices before seal; never IDs on entropy alone, placeholders, example keys, markers or stand-ins; versioned rules, an update rescanning (37.5). *Why:* R-SCRUB-1, R-SCRUB-5; CO-74: "scrub things that look like api tokens from the history".

**D-SCRUB-2 (proposed).** Each value is remembered on the person's redaction list, record kind 62, by its whole HMAC-SHA256 under their redaction key, with its kind, service, first sighting, state and decider, and only for a long vendor token its last 4 characters, never the value; the key, in an owner-bound `secret` repo, has epochs; the marker's 8 hex only point; RECORD.md's file hashes are taken after redaction (37.6). *Why:* R-SCRUB-3; CO-74: "remember the pattern (using a salted hash match)".

**D-SCRUB-3 (proposed).** A run's new values are sealed and used as written until the person answers, asked about in one open question thread of §36, one card a run with each value's surroundings, Redact recommended for vendor formats and nothing for generic kinds, never in Needs you, with no expiry and no default; ur's own formats and PEM private keys are redacted always, with no ask (37.7, 37.5). *Why:* Q-SCRUB-1 and Q-SCRUB-11, decided by the owner (CO-75); Q-SCRUB-7.

**D-SCRUB-4 (proposed).** A value on the list is handled by its decision everywhere, on every device, in every decoded form, without asking again (37.6, 37.7). *Why:* R-SCRUB-3.

**D-SCRUB-5 (proposed).** Before every model call, prompts and tool results pass the redactor, streamed output holding back its tail and side paths masked too; a value on the list as redact becomes its marker, put back only into ur's own call to the value's own service, its kind's hosts or where the person first used it, and never into a command; any other destination keeps the marker, the person seeing the refusal; a tainted run's sending goes to the person; it can't stop a hijacked shell (37.8). *Why:* Q-SCRUB-2, decided by the owner (CO-75).

**D-SCRUB-6 (proposed).** Redact rewrites every place of the person's history that holds the value, denied and blocked calls included, found by postings, the index and a scan, with no model in its path: each entry replaced by a kind 63 entry with markers and its old body erased, encrypted reasoning that may hold it dropped, copies purged on every device and in storage, done only when every holder confirms (37.9). *Why:* R-SCRUB-4; CO-74: "scrubbing from history avoid having to rotate the tokens".

**D-SCRUB-7 (proposed).** Every redaction names where the text already went, from each call's own record: each model neither local nor in a TEE that read it, with the owner's caveat that it can't remove the text from that provider's logs, an AP model with a note, and each other way it left in the clear, vendor-synced copies among them; a token adds "Rotate it." (37.10). *Why:* R-SCRUB-6, R-SCRUB-10; Q-SCRUB-3, decided by the owner's words (CO-74).

**D-SCRUB-8 (proposed).** An attached harness's transcript and hook payloads are redacted at ingest; its own model's calls count for the caveat, which its sessions usually carry; its many stores are named and offered for redaction each time (37.13). *Why:* Q-SCRUB-4, decided by the owner (CO-75).

**D-SCRUB-9 (proposed).** Keep and Drop record a value as "kept by you", never as proof it isn't secret, never asked about again; Settings lists every decision, with Redact instead (37.7). *Why:* R-SCRUB-3; Q-SCRUB-15; Q-SCRUB-17, decided by the owner (CO-75).

**D-SCRUB-10 (proposed).** `redact`, built in on every surface and only the person's, takes any string without echo, finds it in every decoded form, shows the count and asks once, then redacts with no hold and lists it for good; files in EVS are named, not rewritten (37.12). *Why:* R-SCRUB-8; Q-SCRUB-8, Q-SCRUB-9, Q-SCRUB-12, Q-SCRUB-16.

**D-SCRUB-11 (proposed).** Each team member has their own list and key; a redaction covers their vault, and every team record entry that holds the value is flagged to the team's admins, another author's to its author too, never with the value (37.21). *Why:* RECORD.md section 8: an author can't erase a team record entry.

**D-SCRUB-12 (proposed).** Coverage counts values, asks, redactions, fills and stand-ins; the bench's synthetic corpus measures misses and false positives by kind and rule version (37.22). *Why:* R-SCRUB-7; §31.4.

**D-SCRUB-13 (proposed).** The console draws on the alternate screen and redraws from the redacted history, never sending ESC[3J; the apps and ur.io re-render on every device; what no program reaches is named (37.11). *Why:* R-SCRUB-9; Q-SCRUB-10.

**D-HUMAN-1 (proposed).** A stand-in is `⟦ask:<kind>:<label>⟧`, or `⟦secret:<name>⟧` for a saved value, its label limited to safe characters, accepted only in the fields a tool declares, standing in a command for a path that reads as the value; its brackets mean nothing to a shell, JSON, HTML, Markdown, YAML, a URL or a template language (37.14). *Why:* R-HUMAN-1; Q-HUMAN-5.

**D-HUMAN-2 (proposed).** The value is typed into ur's own dialog on the device the person is at, never an agent's terminal or a harness's chat; it shows the label as the agent's words, the run's task, the call and where the value goes, scheme, host and port flagged or the enclave with its egress; input is masked; Submit approves the call and needs the person's presence; Cancel declines that call alone; a run no one attends waits (37.15). *Why:* R-HUMAN-2; Q-HUMAN-1, decided by the owner (CO-75); Q-HUMAN-4.

**D-HUMAN-3 (proposed).** A value fills only a command in the person's attested enclave, through `ur bash`, `enclave_exec`, or the Harness's `bash` and `ssh_exec` there, sealed to the enclave and passed on an fd or stdin, never an environment variable or argv, to a process run as a sandbox user the agents' processes can't trace or read, within the enclave's egress; or a `service_call` to the host the dialog names; `ur bash` runs only on enclaves (37.16). *Why:* R-HUMAN-4, R-HUMAN-5; CO-76; CO-6; Q-HUMAN-3.

**D-HUMAN-4 (proposed).** Logs, records, transcripts and Coverage keep the stand-in and that the person answered, never the value; for the run the value's hash is on the run's list, so an echo in any decoded form is redacted, an echo transformed past them getting the caveat as any redaction; then it goes (37.17). *Why:* R-HUMAN-3.

**D-HUMAN-5 (proposed).** A value fills one call by default; "Use for this run" keeps it sealed until the run ends or 8 hours pass; "Save to my vault" keeps it in an owner-bound `secret` repo, bound to its destination, filling later runs after one confirmation a run (37.18). *Why:* Q-HUMAN-2, decided by the owner (CO-75).

**D-HUMAN-6 (proposed).** An attached harness's agent uses stand-ins through `ur bash` and ur's MCP tools, which run in the person's enclave and print redacted output, never its own shell tool; ur's MCP tools never collect a value through a form; the core skill and the guided prompt teach it (37.19). *Why:* CO-76; owner decision 819.

**D-HUMAN-7 (proposed).** The dialog names the destination, the run's task and the asking agent, warns in a tainted run, keeps the call's outward rules and never lets the classifier answer; a stand-in declined twice is refused for the run (37.20). *Why:* R-HUMAN-2; §27.7.

**D-HUMAN-8 (proposed).** Coverage and the bench count stand-ins asked, answered and declined, and values seen in a log, which must be zero; the bench adds paired lures and "log in first" pages, scored from what was submitted (37.22). *Why:* R-HUMAN-3; §31.4.

#### 37.26 Questions

**Q-SCRUB-1.** Before the person answers, is a new token redacted or kept? *Options:* (a) redacted at once, provisionally, its clear value held only on the device that found it, sealed, for up to 7 days, Keep restoring it; (b) kept as written and used until the person answers, Redact then removing it from history. *Answer:* (b). **Decided by the owner 2026-12-07 (CO-75):** "Kept until you answer". The design had recommended (a), which keeps a token from models and the record while the person decides; the owner chose to keep the person's work as it is until they decide, and 37.10's caveat names where the value went meanwhile. *Decider:* owner, decided (CO-75).

**Q-SCRUB-2.** Do models see a value the person chose to redact? *Options:* (a) no: they see the marker, and the Harness puts the value back on the person's device for a tool call that needs it, where it belongs; (b) no, and nothing fills it, so the agent can't use it; (c) yes: redaction is for history alone. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-75):** "No, filled into tools locally (Recommended)". Before the person answers, Q-SCRUB-1 holds and the value is used as written. Where it belongs is the value's own service alone, since a fill anywhere else would send a token wherever a planted instruction names its marker (37.8). *Decider:* owner, decided (CO-75).

**Q-SCRUB-3.** Is the person told when a value already left their devices in the clear? *Options:* (a) yes: every redaction names each model neither local nor in a TEE that read it, and each other way it left, with "Rotate it." for a token; (b) no. *Answer:* (a), decided by the owner's own words (CO-74): "if the redacted text was ever sent to a non-tee or non-local model, we have to put caveats on the redaction that it cannot remove it from any model logs". Other ways it left in the clear, a push or an outward call, are named the same way. *Decider:* owner, decided (CO-74).

**Q-SCRUB-4.** Are attached harnesses' own transcript files on disk redacted too? *Options:* (a) offered each time: the result names each harness store that holds the text and offers to redact it there; (b) always, automatically; (c) never touched, only named. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-75):** "Offer it each time (Recommended)". Those stores belong to the harness, so the person chooses each time. *Decider:* owner, decided (CO-75).

**Q-SCRUB-5.** How long is a provisional hold? *Options:* (a) 7 days, then a redaction; (b) no hold. *Answer:* (b), no hold (CO-75): a new value is kept as written until the person answers, so nothing is held apart and nothing expires. *Decider:* peer review.

**Q-SCRUB-6.** What does a marker show? *Options:* (a) the kind and 8 hex of the HMAC, only a pointer, the list matching by the whole HMAC, and the last 4 characters only in the person's own Settings, only for a vendor token of at least 20 characters; (b) the last 4 characters in the marker too. *Answer:* (a). A marker sits in the record and in every export; 4 characters of a short secret are a large part of it, and 32 bits collide among tens of thousands of markers. *Decider:* peer review.

**Q-SCRUB-7.** How are false positives on hashes and UUIDs kept down, and how is the person asked? *Options:* (a) each rule's allowlist, an entropy threshold per kind, no ID on entropy alone, placeholders and example keys skipped, Keep remembered by HMAC, and one card a run recommending Redact only for vendor formats; (b) a model judging each match; (c) a card for each value. *Answer:* (a). A model call for each match sends what it judges to that model; a card for each value meets the alert fatigue that turned half a scanner's warnings into bypasses. *Decider:* peer review.

**Q-SCRUB-8.** Which forms does `redact`, and the list, match? *Options:* (a) the exact string and its base64 at any offset, percent, hex, JSON, unicode and HTML escapes and UTF-16; (b) the exact string alone; (c) fuzzy matches too. *Answer:* (a). Those are the ways a value reappears in transcripts and tool output, and the ones real attacks use to get past masking; fuzzy matching would rewrite text that only resembles it. *Decider:* peer review.

**Q-SCRUB-9.** Does `redact` ask before acting? *Options:* (a) it shows the count and asks once, then acts, with no hold; (b) it acts at once; (c) it asks for each place. *Answer:* (a). The person asked to redact; the count catches a slip, and one answer covers every place. *Decider:* peer review.

**Q-SCRUB-10.** Is the terminal's scrollback cleared? *Options:* (a) no: the console draws on the alternate screen, which never enters the scrollback, and redraws from the redacted history, never sending ESC[3J, and the result names what the main screen and other programs keep; (b) cleared with ESC[3J, without asking; (c) ESC[3J after asking. *Answer:* (a). ESC[3J clears everything above, not only the value, which users of another harness objected to; iTerm2 asks before honoring it and GNU screen ignores it, so it can't be promised anyway. *Decider:* peer review.

**Q-SCRUB-11.** Do ur's own credential formats and PEM private keys stay redacted automatically, without asking? *Options:* (a) yes: `urn_`, `ur-authkey-` (with any `#` bundle), `ur_sk_` and PEM private keys are redacted at seal and before sending, with no ask, as §16.7 does today, everything else asking first; (b) they ask too. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-75):** "Yes, always redacted (Recommended)". They are always secret, and they protect the network. *Decider:* owner, decided (CO-75).

**Q-SCRUB-12.** May `redact` take a short or common string? *Options:* (a) yes, any string, as the owner said, one under 8 characters or found in more than 100 places showing a sample of its matches first, and one under 4 matched only where it stands alone; (b) a minimum of 8 characters. *Answer:* (a). A PIN is short; the sample and the standalone rule keep a slip from rewriting the person's history. *Decider:* peer review.

**Q-SCRUB-13.** Does a call to an AP model carry the caveat? *Options:* (a) a note, not the caveat: AP is a TEE label, so the owner's caveat doesn't bind it, but its platform could read the text, which the note says; (b) the caveat, as for `none`; (c) nothing. *Answer:* (a). The owner's words name models neither in a TEE nor local, and AP is in a TEE; but §23.5 says its platform can read what it serves, so the person is told. *Decider:* peer review.

**Q-SCRUB-14.** Are PEM blocks that hold no private key asked about? *Options:* (a) no: certificates, public keys and certificate requests are public by design, so they are no candidates; (b) yes, as every other match. *Answer:* (a). §16.7 redacts every PEM block today; asking about each certificate would teach the person to tap Keep without reading. *Decider:* peer review.

**Q-SCRUB-15.** What does Drop do to a redaction's question? *Options:* (a) it keeps the values as written, "kept by you", the close saying "dropped"; (b) it closes the question, which comes back at the next sighting. *Answer:* (a). The owner kept only Finish and Drop (Q-THR-2), and a question that comes back after Drop would be a snooze. *Decider:* peer review.

**Q-SCRUB-16.** Who may redact? *Options:* (a) only the person: `ur redact` on /dev/tty with no harness process among its ancestors, `/redact`, Redact in the apps, and their answers to the ask; (b) agents too, through a tool. *Answer:* (a). A redaction rewrites the record, so an agent that could redact could hide what it did, and an agent asked to clean up restates what it cleans. *Decider:* peer review.

**Q-SCRUB-17.** Is a vendor-format token the person kept still kept from models without a TEE? *Options:* (a) no: Keep restores it fully, as written everywhere, models included; (b) yes: kept as written in history, but a model neither local nor in a TEE reads its marker, filled into calls to its own service. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-75):** "No, Keep means kept (Recommended)". Keep restores the value everywhere, models included, and should it then go to a model without a TEE, 37.10's caveat names where it went. *Decider:* owner, decided (CO-75).

**Q-HUMAN-1.** Where does the human-only prompt appear? *Options:* (a) in ur's own dialog on the device the person is at: the app, the desktop's window, ur.io's page or the console's takeover, never an agent's terminal or a harness's chat; (b) in the terminal the command runs in. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-75):** "ur's own dialog where you are (Recommended)". *Decider:* owner, decided (CO-75).

**Q-HUMAN-2.** Is a value reused? *Options:* (a) for one call by default, with "Use for this run" and "Save to my vault" offered in the dialog; (b) for the run by default; (c) never. *Answer:* (a). **Decided by the owner 2026-12-07 (CO-75):** "Ask each time, options to keep (Recommended)". *Decider:* owner, decided (CO-75).

**Q-HUMAN-3.** Where may a value go? *Options:* (a) only to the destination its dialog shows: a command in the person's attested enclave, through `ur bash`, `enclave_exec`, or the Harness's `bash` and `ssh_exec` there, within the enclave's egress, or the host of ur's own `service_call`, over TLS; never a model or a process on the person's phones and computers; (b) any bundled tool; (c) only a provider in a TEE, or a local process. *Answer:* (a). A login sends its password to the site itself, which is neither a TEE nor local, so what binds is the destination shown, where the fill runs and that no model receives it; `ur bash` runs only on enclaves (CO-76). *Decider:* peer review.

**Q-HUMAN-4.** May a run no one attends ask? *Options:* (a) yes, as any approval does, through Needs you and then each device's rules, the call waiting; (b) no: it fails at once. *Answer:* (a). The call waits like an approval, a wait in Appendix K (K-100), and the agent does other work meanwhile. *Decider:* peer review.

**Q-HUMAN-5.** What does a stand-in look like? *Options:* (a) `⟦ask:<kind>:<label>⟧` and `⟦secret:<name>⟧`, its label limited to safe characters, only in the fields a tool declares; (b) `{{ask:"<label>"}}`; (c) the owner's example, `<user password>`. *Answer:* (a). (b) meets Jinja, Go templates, Handlebars, 1Password and GitHub Actions, and needs escaped quotes in JSON; (c) is the shell's redirection and an HTML tag; and a placeholder substituted anywhere in free text was dropped where it was tried. *Decider:* peer review.

#### 37.27 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A rule misses a token, or an encoding hides one | medium | a token stays in history | decoding before matching; the bench's synthetic corpus; `redact`; a rule update rescans history |
| False positives crowd the asks | medium | asks ignored, or Keep tapped without reading | one card a run; Redact recommended for vendor formats alone; no ID on entropy alone; placeholders and example keys skipped; Keep remembered |
| A new token, kept until answered, reaches a model without a TEE | high | in that provider's logs | the card says where it went already; the caveat and "Rotate it."; ur's formats always redacted; the owner's choice (CO-75) |
| A planted instruction uses a marker to send a value away | medium | a leak | a fill only to the value's own service, never into a command; the refusal shown to the person; a tainted run's sending goes to the person |
| A hijacked shell reads and sends a token directly | medium | a leak no redaction stops | stated plainly; outward rules, approvals and the enclave's egress |
| A dialog phished | medium | a secret typed for an attacker's command | scheme, host and port shown and flagged; the run's task; the tainted warning; presence required; declined twice, refused |
| An enclave command stores a value that an agent later reads | medium | a value in an agent's context | the redactor on every result; a sandbox user of its own; the dialog says what a command stores stays |
| A redaction misses a copy: an old export, a device away, encrypted reasoning | medium | the value survives | every holder confirms; exports named; encrypted reasoning dropped; the read-back; K-101 |
| A stolen redaction key lets a holder of the list test guesses at a short value | low | a short value guessed | the key never leaves the person's devices unsealed; human-only values leave no hash after their run; epochs |
| A redaction removes text the person needed | low | lost text | the count and a sample first; the marker names its kind; only the person redacts |
| Scanning a large vault is slow | medium | a redaction takes hours | postings first, then the index, then a background scan with a keyed prefilter on the device that holds the most, with progress |
| A terminal or the system keeps a copy | high | the value on a screen elsewhere | the alternate screen; named in the result |

#### 37.28 Phasing

This section lands in the second pass, after entry 4, in three steps, the first of them its critical first pass, as §35.6 has it:

1. **Redaction first.** The redactor with its rules and decoding, the list and its key, the run's ask as an open question (CO-75), ur's formats always, the live check before every model call with fills to each value's own service, `ur redact` and `/redact`, the rewrite of the vault with every holder's confirmation, the caveat, the console's redraw, and Settings › Privacy › Redacted.
2. **Then human-only input**: stand-ins, the dialog on every surface with presence, `ur bash` and `enclave_exec` in enclaves with their sandbox user, `service_call`, reuse and saved secrets, and the skill's paragraph.
3. **Then the rest**: Redact on selected text and re-rendering in the apps and on ur.io, attached harnesses' stores, teams' flags, rule updates' rescans, and the bench's corpus, paired lures and log audit.

§19.4 counts the effort.

### Changes to the current text

Each item names the place, quotes enough of its words to find them, and gives the new words. The DESIGN.md and RECORD.md items come first, as of origin/sidecar 2d14215d, since no earlier entry changes either. The DESIGN-COMPUTE.md items quote the text with entries 1, 3 and 4 folded in: origin/sidecar 2d14215d, then entry 1's 121 items, entry 3's 114 and entry 4's 75. Each quote occurs once in its document. An item marked "entry 1's text", "entry 3's text" or "entry 4's text" quotes words that entry adds or changes, and changes them again. "Replace" swaps the quoted words for the new ones; "After … add" inserts the new text on the line after the quoted one. The items run in each file's order. §37, above, goes in after §36 and before Appendix A; Appendix K's changes follow these items, in their own section.

#### DESIGN.md

1. **DESIGN.md §16.7, Redact before seal.** Replace:

```text
A vendored gitleaks rule subset (MIT), PEM blocks, JWTs, the `urn_`, `ur-authkey-` (with any `#` bundle) and `ur_sk_` formats, and high-entropy assignments become `[REDACTED:<rule>:<8 hex of HMAC(local key, value)>]`;
```

with:

```text
The `urn_`, `ur-authkey-` (with any `#` bundle) and `ur_sk_` formats and PEM private keys become `[REDACTED:<rule>:<8 hex of HMAC(K_r, value)>]`, K_r the member's redaction key, always and with no ask; any other match of the secret rules, a vendored gitleaks rule subset (MIT), JWTs, high-entropy assignments and DESIGN-COMPUTE.md §37.5's additions, each matched in its decoded forms too, becomes that marker once the member chooses to redact it, and until they answer is sealed as written and asked about once, the member's decision kept on their redaction list by the value's keyed hash, never the value, and a value redacted later rewritten in every entry that holds it (16.8; DESIGN-COMPUTE.md §37.5 to §37.9, CO-74, CO-75); a tagged sidecar, which holds no redaction key, redacts every match, as before;
```

2. **DESIGN.md §16.7, shared writes.** Replace:

```text
shared writes refuse on a match.
```

with:

```text
shared writes refuse on a match the member hasn't kept (DESIGN-COMPUTE.md §37.7).
```

3. **DESIGN.md §16.8, redaction.** After the paragraph that starts `- **Erasure.** The body (paths, commands, recipients, text)`, add:

```text
- **Redaction** (DESIGN-COMPUTE.md §37.9; CO-74). A member's redaction rewrites each entry of their vault that holds the value as an erasure does: a `redacted` entry, kind 63, holds the body with each occurrence replaced by its marker and names the entry it replaces by `ContentRef`; then an ERASE of the old body's key, which reaches every copy as above, and an `erasure` entry, reason 5, `redaction`. The old header stays in its writer's chain, so every chain still verifies, and readers show the replacement in its place. A team record entry is its admins' to redact, since an author can't erase one (RECORD.md section 8).
```

#### RECORD.md

4. **RECORD.md section 5, file hashes.** Replace:

```text
file hashes        before_sha256, after_sha256 and BlobBody.sha256: SHA-256 of a file's bytes as captured, before
                   redaction (§16.7's ledger); InstructionFile.sha256 the same of that file
```

with:

```text
file hashes        before_sha256, after_sha256 and BlobBody.sha256: SHA-256 of a file's bytes as sealed, after
                   redaction, so no reader can test a guess at a redacted value against them, a later redaction
                   taking them again in the entries it rewrites (DESIGN-COMPUTE.md §37.6, §37.9); §16.7's ledger
                   keeps the bytes' own hashes in the device's restore point; InstructionFile.sha256 the same of
                   that file
```

5. **RECORD.md section 6, `ChangedPath`.** Replace:

```text
bytes before_sha256 = 2; bytes after_sha256 = 3;  // §16.7's ledger; empty when absent or unknown
```

with:

```text
bytes before_sha256 = 2; bytes after_sha256 = 3;  // after redaction (section 5's file hashes); empty when absent or unknown
```

6. **RECORD.md section 6, `BlobBody`.** Replace:

```text
bytes sha256 = 3;                         // the bytes as captured, before redaction: the ledger's after_sha256
```

with:

```text
bytes sha256 = 3;                         // the bytes as sealed, after redaction: the change's after_sha256
```

#### DESIGN-COMPUTE.md: front matter and §2

7. **Item 1 of the list of additions** (entry 4's text). Replace:

```text
until the person finishes or drops each (CO-72, §36).
```

with:

```text
until the person finishes or drops each (CO-72, §36). Tokens are found in history on the person's own devices, each new one asked about once and redacted everywhere at their word, and a person types a secret into a dialog only they can answer, which puts it straight into the tool that needs it (CO-74, CO-76, §37).
```

8. **Owner statements, the lead-in** (entry 4's text). Replace:

```text
and for CO-72 and CO-73 2026-12-07, in the order given.
```

with:

```text
and for CO-72 to CO-76 2026-12-07, in the order given.
```

9. **Owner statements, the table** (entry 4's text). After the row that starts `| CO-73 | Asked CO-72's questions one at a time`, add:

```text
| CO-74 | "in our harness, i think we should automatically scrub things that look like api tokens from the history. the first time a new token is detected, it should ask the user if they want to scrub it from history, and remember the pattern (using a salted hash match). since the only history is in evs, scrubbing from history avoid having to rotate the tokens, etc. We should add this as a feature on the audit path, a local safety that avoid sensitive information ever leaking." Then, continuing: "also there should be a built in command "redact" that can take any string and redact it"; and: "redaction should remove it from the ui scrollback and the evs history"; and: "if the redacted text was ever sent to a non-tee or non-local model, we have to put caveats on the redaction that it cannot remove it from any model logs" (2026-12-07) | §37.1 to §37.13, §37.21 to §37.28; Appendix K; §2.4, §2.5, §2.8, §7.2, §7.4 to §7.7, §7.11, §7.12, §15.1 to §15.4, §18, §19.1, §19.4, §21.6, §24.1, §24.2, §24.5, §24.6, §24.8, §24.9, §24.11, §24.13 to §24.15, §31.12, §32.4, §36.5, §36.6, §36.18; DESIGN §16.7, §16.8; Appendices A to I |
| CO-75 | Asked CO-74's questions one at a time: Q-SCRUB-1 "Kept until you answer", not the recommended answer: a new token is stored and used as written until the person answers, and if they choose Redact, it's removed from history then; Q-SCRUB-2 "No, filled into tools locally (Recommended)"; then, asked whether ur's own credential formats (`urn_`, `ur-authkey-`, `ur_sk_`) and PEM private keys stay redacted automatically without asking, Q-SCRUB-11 "Yes, always redacted (Recommended)"; Q-SCRUB-4 "Offer it each time (Recommended)"; then, asked CO-76's questions, Q-HUMAN-1 "ur's own dialog where you are (Recommended)" and Q-HUMAN-2 "Ask each time, options to keep (Recommended)"; then, asked the question the research raised, Q-SCRUB-17 "No, Keep means kept (Recommended)"; and, asked to confirm Q-CTXH-10, "Yes, redact history (Recommended)" (2026-12-07) | the questions named, Q-CTXH-10 among them; §37.5, §37.7, §37.8, §37.13, §37.15, §37.18, §24.14; Appendices B, F and G |
| CO-76 | "the harness should support a direct to tool so that any sensitive information can be entered into a special prompt, which is fed directly into tool calls and the actual value is scrubben from audit logs and session logs. this is similar to apple's "human only" input dialogs. the special human input should be integrated with bundled tools, so that a special standin can be added in the tool call that gets filled by user input, e.g. `ur tool <user password>` and the user password gets prompted and filled" Then, continuing: "also i propose we have `ur bash ...` to run bash commands, that also supports the direct to human replacements. `ur bash ...` would work only on enclaves" (2026-12-07) | §37.14 to §37.20; Appendix K; §2.4, §2.5, §7.4 to §7.6, §7.12, §15.1 to §15.4, §20.9; Appendices A to I |
```

10. **How to read, Codes** (entry 4's text). Replace:

```text
PAR §34, DUE §35, THR §36.
```

with:

```text
PAR §34, DUE §35, THR §36, SCRUB and HUMAN §37.
```

11. **How to read, the invariants.** Replace:

```text
Compute invariants are IC-1 to IC-25 (§2.4).
```

with:

```text
Compute invariants are IC-1 to IC-27 (§2.4).
```

12. **How to read, the second pass** (entry 4's text). Replace:

```text
, entry 3 (CO-69, CO-70) adds §35, and entry 4 (CO-72) adds §36.
```

with:

```text
, entry 3 (CO-69, CO-70) adds §35, entry 4 (CO-72) adds §36, and entry 6 (CO-74, CO-76) adds §37.
```

13. **Contents** (entry 4's text). After:

```text
- [36. No work left behind: open questions and unmerged work](#36-no-work-left-behind-open-questions-and-unmerged-work)
```

add:

```text
- [37. Redaction and human-only input](#37-redaction-and-human-only-input)
```

14. **§2.4, the invariants.** After the paragraph that starts `- **IC-25.** A run for an attached session`, add:

```text
- **IC-26.** A value on the person's redaction list as redact, and every match of URnetwork's credential formats or a PEM private key, reaches no model call's context, record entry, event or screen once the redactor has seen it, in any form it decodes; the Harness puts it back only into ur's own call to the value's own service, never into a command, and a value sealed before it was listed is rewritten on every holder of the person's history (§37.8, §37.9).
- **IC-27.** A human-only value is typed only into ur's own dialog, behind the person's presence, and reaches only the command its call runs in the person's attested enclave, sealed to that enclave and passed on an fd or stdin to a process the agents' processes can't trace or read, or the one host the dialog names, in a `service_call` ur's daemon sends over TLS: never a model, an environment variable, a record entry, a log, a transcript, a screen, a harness's own tool or a process on the person's phones and computers (§37.15, §37.16).
```

15. **§2.5, key custody.** After the row that starts `| A connection's OAuth credentials: refresh tokens, per platform where`, add:

```text
| A member's redaction key, K_r (§37.6) | 32 random bytes in an owner-bound `secret` repo of the member's, sealed again inside it to the ReaderKey of each of their consented devices, their agents' enclaves among them, as `S_m` is, with epochs, each old epoch's key kept to match its entries | the member's devices and enclaves; with the list as well, a guess at a short value can be tested, never a value read |
| A saved human-only value (§37.18) | its own owner-bound `secret` repo, sealed again inside to the ReaderKeys of the member's devices that use it, their enclaves among them; a device's memory or an enclave's daemon during the call it fills | as a connection's credentials: the member's devices and enclaves |
```

16. **§2.8, what servers learn** (entry 4's text). After the paragraph that starts `Open threads (§36) add nothing to these lists.`, add:

```text
Redaction and human-only input (§37) add nothing to these lists. The redaction list and its replacements are record kinds 62 and 63 in the person's vault, sealed on the device, and a redaction's erasures and new entries reach a store together, so a store learns that the person rewrote that many entries at that time, never what; a human-only value crosses URnetwork's network only sealed to the person's attested enclave, or inside a `service_call`'s TLS to its host (§37.23).
```

#### §7

17. **§7.2, the requirements** (entry 4's text). After the row that starts `| R-HARN-20 |`, add:

```text
| R-HARN-21 | What looks like a credential is found in history on the person's own devices, each new value asked about once and remembered by a keyed hash, a value the person redacts removed from all their history and the screens and never read by a model again; and a person gives a tool a secret through a dialog only they can answer, the value going to that call alone, never to a model, a log or a screen | CO-74; CO-76 |
```

18. **§7.4, the loop's table, after the Left open row** (entry 4's text). After the row that starts `| Left open | (ours) before a run ends`, add:

```text
| Secrets | (ours) before each model call, the person's prompts and every tool result pass the redactor: ur's own credential formats and the values the person chose to redact become markers, and a new value is kept as written and asked about once (CO-75); streamed output holds back its tail until the redactor has seen it; at execution a marker is put back only into ur's own call to its value's own service, and a stand-in is filled from the person's human-only dialog (§37.7, §37.8, §37.16) |
```

19. **§7.5, `bash`.** Replace:

```text
output caps 256 KiB a stream |
```

with:

```text
output caps 256 KiB a stream; in an enclave, a stand-in in its command is filled from the person's human-only dialog on an fd or stdin, never an environment variable, the command run as a sandbox user of its own; a marker is never filled into a command; its output is redacted (§37.8, §37.16, §37.17) |
```

20. **§7.5, `ssh_exec`.** Replace:

```text
| §12: one command, structured stdout, stderr and exit code |
```

with:

```text
| §12: one command, structured stdout, stderr and exit code; stand-ins as `bash`'s, to the person's own enclave alone (§37.16) |
```

21. **§7.5, `service_call`.** Replace:

```text
| one HTTPS call to a connection's API hosts; the daemon attaches the token, which the agent never sees |
```

with:

```text
| one HTTPS call to a connection's API hosts; the daemon attaches the token, which the agent never sees, fills a stand-in in the request for that call alone, to the host named in the person's dialog, and fills a marker only where the host is its value's own service (§37.8, §37.16) |
```

22. **§7.5, stand-ins and markers.** After the paragraph that starts `` **Every tool** (CO-67) also takes `background: true` ``, add:

```text
**Stand-ins and markers** (CO-74, CO-76). A call's string arguments may hold a stand-in, `⟦ask:<kind>:<label>⟧` or `⟦secret:<name>⟧`, which `bash` and `ssh_exec` in the person's own enclave and `service_call` fill from the person's human-only dialog, in the fields each declares, every other tool refusing one before anything is asked (§37.14 to §37.18); and markers, `[REDACTED:<rule>:<8 hex>]`, which the Harness puts back from the run's fills only into ur's own call to the value's own service, `service_call` or `web_fetch`, never into a command, any other destination keeping the marker and the person seeing the refusal (§37.8). The record, the events and the screen keep both as written, never the values.
```

23. **§7.6, the events' table** (entry 4's text). After the row that starts `` | `thread` | sidecar | ``, add:

```text
| `redaction` | sidecar | a value found, asked about, decided or redacted: its kind, the last 4 characters of a token of at least 20, where it was found, how many places hold it, the holders still to confirm, and where it already went (§37.10); never the value | the ask's card in its run, `redact`'s count and result, and Settings › Privacy (DESIGN-UI.md T38 to T40, CN10) |
| `human_input` | sidecar | a stand-in waiting, answered or declined: its label and kind, the call it fills, where the value goes, the run, its agent and taint, and how it was filled; never the value (§37.15, §37.17) | ur's own human-only dialog on the device the person is at, which the sdk's `HumanInputs()` answers, never a `ui_response`; an item in Needs you (DESIGN-UI.md T42, CN11) |
```

24. **§7.7, redaction before seal.** Replace:

```text
- Redaction before seal (DESIGN §16.7) applies to every entry, as to any run.
```

with:

```text
- Redaction before seal (DESIGN §16.7) applies to every entry, as to any run, as §37 sets it: ur's own credential formats and the values the person chose to redact become markers, any other match is kept as written and asked about once (CO-75), and a value redacted later is rewritten wherever it was sealed (§37.9).
```

25. **§7.11, `/redact`.** After the paragraph that starts `` `/guide` shows it again. ``, add:

```text
`/redact` redacts a string from the person's history and the screens (§37.12): alone, it opens a masked field (DESIGN-UI.md CN10); with a string after it, it redraws the prompt's line without it; neither is ever kept in the prompt history or the record. Once a redaction is done, the console redraws its alternate screen from the redacted history, never sending ESC[3J, and the result names what the terminal's main screen and other programs keep (§37.11). A run's human-only prompt opens as a takeover with a masked field (§37.15; DESIGN-UI.md CN11).
```

26. **§7.12, redaction and human-only input.** After the paragraph that starts `**The record.** A run lands in the agent record`, add:

```text
**Redaction and human-only input** (CO-74, CO-76). A session's transcript and hook payloads pass the redactor at ingest, before seal; its own model's calls count for a redaction's caveat, from what the transcript shows, and since the session's harness calls its own provider, a printed token has usually left before ingest sees it, so its redactions usually carry the caveat; and its many stores, the transcript JSONL among them, are named and offered for redaction each time (§37.13, Q-SCRUB-4). Its agent gets a secret through `ur bash` and ur's MCP tools, which run the command in the person's enclave, not on the device that holds the session, the person typing the value into ur's own dialog where they are, never the session's terminal, and the output coming back redacted (§37.19).
```

27. **§7.17, phasing** (entry 4's text). After:

```text
No work left behind (CO-72) comes in the second pass after them, in §36.23's three steps.
```

add:

```text

Redaction and human-only input (CO-74, CO-76) come in the second pass after it, in §37.28's three steps.
```

#### §15 to §21

28. **§15.1, `ur redact`, `ur bash`** (entry 4's text). After the row that starts `` | `ur threads folders`, `ur threads add <dir>`, `ur threads remove <dir>` | ``, add:

```text
| `ur redact [<string>]` | §37.12: redacts a string from all of the person's history and the screens: with no argument it reads the string from /dev/tty without echo, and with one it warns that the shell may keep it; shows how many places hold it, and asks once; refused to a caller with a harness process among its ancestors (DESIGN §5.8) |
| `ur redactions [--json]`, `ur redactions redact <id>`, `ur redactions keep <id>` | §37.7: the redaction list's asks and decisions, each with where its value already went; `redact` and `keep` answer an ask, or change a decision, each read from /dev/tty and refused to a caller with a harness process among its ancestors |
| `ur secrets [ls]`, `ur secrets add <name>`, `ur secrets rm <name>` | §37.18: the person's saved human-only values by name; `add` reads the value from /dev/tty without echo; each refused to a caller with a harness process among its ancestors |
| `ur bash [--enclave <name>] [--] <command>` | §37.16: one command, run with bash in the person's enclave, their agents' enclave by default, as `enclave_exec` runs it, stand-ins filled from the person's human-only dialog on an fd or stdin, as a sandbox user of its own, and its output redacted; refused anywhere but on the person's enclaves, naming why (CO-76) |
```

29. **§15.2, `enclave_exec`.** Replace:

```text
| `ssh_exec` to an enclave the session's sidecar may reach |
```

with:

```text
| `ssh_exec` to an enclave the session's sidecar may reach; a stand-in in its command filled from the person's human-only dialog, in their own enclave alone, on an fd or stdin as a sandbox user of its own, and its output redacted (§37.16, §37.17) |
```

30. **§15.2, `service_call`.** Replace:

```text
| §25.9's tool under §25.10's classes; no `connection_request`, which only a person in the apps or at the terminal can answer (Q-CONN-12) |
```

with:

```text
| §25.9's tool under §25.10's classes; no `connection_request`, which only a person in the apps or at the terminal can answer (Q-CONN-12); a stand-in in its request filled from the person's human-only dialog, the host named there (§37.16) |
```

31. **§15.3, the sdk** (entry 4's text). After:

```text
                                                        // AddListener(...): thread events (§7.6)
```

add:

```text
func (self *Sidecar) Redactions() *SidecarRedactions    // §37: List(json) json, the list's asks and
                                                        // decisions with where each value went;
                                                        // Decide(id, "redact"|"keep") error; Preview(text)
                                                        // json, the count and a sample of the places
                                                        // that hold it; Redact(previewId) json; each
                                                        // the person's own act in the app's UI; Secrets()
                                                        // json and EraseSecret(name) error;
                                                        // AddListener(...): redaction events (§7.6)
func (self *Sidecar) HumanInputs() *SidecarHumanInputs  // §37.15: AddListener(...): human_input requests,
                                                        // which the app shows in its own dialog;
                                                        // Submit(id, valueBytes, keep) error, keep "call",
                                                        // "run" or "save", and Cancel(id) error, the
                                                        // person's own acts in the app's UI, never an
                                                        // RPC answer; the value sealed at once
```

32. **§15.4, the apps** (entry 4's text). After the paragraph that starts `**No work left behind** (CO-72, UI-45). The bot tab's top row`, add:

```text
**Redaction and human-only input** (CO-74, CO-76). The redactor's ask shows as one card a run, and under Waiting on you in the review: each new value with its surroundings, masked, where it already went, and Redact and Keep, Redact recommended for vendor formats alone; Redact on selected text, in any run, shows the count and redacts, the result naming where the text went and what no program reaches; Settings › Privacy lists the redaction list and the saved secrets, from `Redactions()`. A human-only prompt opens as the app's own dialog, from `HumanInputs()`, with the label as the agent's words, the run's task, the call, where the value goes, scheme, host and port flagged or the enclave with its egress, a masked field in the platform's secure field, and Use for this run and Save to my vault; Submit is the person's approval, and always needs the device's own presence check. Every surface re-renders an open run once a redaction is done (§37.7 to §37.18; DESIGN-UI.md T38 to T42).
```

33. **§18, the table** (entry 4's text). After the row that starts `| No work left behind (CO-72) |`, add:

```text
| Redaction and human-only input (CO-74, CO-76) | INTEGRATION.md's SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10: each kind found, in prompts, results and transcripts, decoded forms included; ur's formats always redacted; a run's new values kept and asked about on one card, with no expiry; Redact rewriting all history, on every holder, encrypted reasoning dropped, and Keep remembered on another device as kept by you; models reading markers, values filled only into calls to their own services; the caveat for a model without a TEE and for a push; an attached harness's transcript and the offer for its files; `ur redact`, `/redact` and Redact on selected text, encoded forms, the console's alternate screen redrawn and the other screens; a rule update's rescan; teams; exports; memory, threads and the index; Coverage and the bench; a stand-in filled from the dialog and never logged, its echo redacted, Cancel, reuse and saved secrets; `ur bash` in enclaves alone, on an fd as a sandbox user, out of argv and the environment; an attached session through `ur bash`; the dialog on the right device, presence required; a tainted run's warning and a flagged host; a run no one attends; and the log audit at zero, with paired lures |
```

34. **§19.1, the second pass** (entry 4's text). After the paragraph that starts `**No work left behind** (CO-72). In the second pass`, add:

```text
**Redaction and human-only input** (CO-74, CO-76). In the second pass, after entry 4's open threads, in three steps (§37.28): first redaction, the redactor, the list, the ask, the live check, `redact`, the rewrite of the vault and the caveat, on M11's loop and M3's record; then human-only input, stand-ins, the dialog, `ur bash` in enclaves (M14) and saved secrets; then the apps' Redact on selection, attached harnesses' files, teams, rule updates and the bench.
```

35. **§19.4, effort** (entry 4's text). After the paragraph that starts `No work left behind (CO-72) adds about`, add:

```text
Redaction and human-only input (CO-74, CO-76) add about 9 to 14.75 engineer-months by inference, in the second pass, all of it track H's and none of it waiting on another company. First, redaction: the redactor and its rules with their decoding, the list with its key and epochs, record kinds 62 and 63, and the live check before model calls with its held-back tail and fills to each value's own service 1.75-2.75; the ask as an open question, its card and the caveat read from the record 0.75-1.25; the rewrite of history, the erasures, the index's closures, every holder's purge and confirmation 1.5-2.5; `redact` on every surface with its encoded forms and scan 0.75-1.25; and the screens 0.25-0.5. Then human-only input: stand-ins and their filling in enclaves and `service_call`, `ur bash` with its sandbox user and process namespace 1.25-1.75; the dialog on every surface with the presence prompt 0.75-1.25; and reuse with saved secrets 0.5-0.75. Last, attached harnesses' files and skills, teams' flags, exports and rule updates 0.75-1.25; and the bench's corpus, the log audit and Coverage 0.75-1.5. So the whole, with the second pass's CO-67, CO-69, CO-72, CO-74 and CO-76, is about 150.25 to 215.
```

36. **§20.9, the skill.** After:

```text
- the record: your run is recorded; nothing you need to do
```

add:

```text
- secrets: never ask the person to type a password, token or code in the chat; write a stand-in where
  the value goes, in ur bash or a tool that takes one: --password-stdin < ⟦ask:password:Docker Hub⟧;
  the person types it into sidecar's own dialog, and only the command gets it; ur bash runs in the
  person's enclave; you see the stand-in, never the value, and a value in a result shows as
  [REDACTED:…], which sidecar fills only into a call to the value's own service
```

37. **§21.6, before sending.** Replace:

```text
(email addresses, phone numbers) both;
```

with:

```text
(email addresses, phone numbers) both, a value the person kept as not secret passing (§37.7);
```

#### §24

38. **§24.1, what stays out.** Replace:

```text
web search results; matches of DESIGN §16.7's secret rules; and details
```

with:

```text
web search results; URnetwork's credential formats and the values the person chose to redact, which DESIGN §16.7's redaction marks (§37); and details
```

39. **§24.2, R-CTXH-7.** Replace:

```text
| R-CTXH-7 | CO-26's footing for search results, DESIGN §16.7's secret rules and `keep: false` still bind what is kept
```

with:

```text
| R-CTXH-7 | CO-26's footing for search results, DESIGN §16.7's redaction as §37 sets it, and `keep: false` still bind what is kept
```

40. **§24.5, versioning.** Replace:

```text
Nodes and blobs are record stream files, created once and never replaced, so a versioning setting does not apply to them.
```

with:

```text
Nodes and blobs are record stream files, created once and never replaced, so a versioning setting does not apply to them; a redaction replaces one only as an erasure does, a `redacted` entry standing in its place (§37.9).
```

41. **§24.6, the check.** Replace:

```text
           against request_sha256, and each part the device holds against its own sha256: equal is verified; an
           erased node, a pruned part, or a node whose body is withheld or dropped (24.5), reads as unverifiable
```

with:

```text
           against request_sha256, and each part the device holds against its own sha256: equal is verified; an
           erased node, a redacted one (§37.9), a pruned part, or a node whose body is withheld or dropped
           (24.5), reads as unverifiable
```

42. **§24.8, the gateway.** After:

```text
search     the hosted search's results are stubs wherever they appear (24.9)
```

add:

```text
redact     its items pass the redactor before they are sealed, as a transcript's do (§37.5); the gateway
           forwards a request as the harness wrote it, since the harness's model reads its own context
           (§37.13)
```

43. **§24.9, the person's redaction rules.** Replace:

```text
DESIGN §16.7's secret rules (its gitleaks subset, PEM blocks, JWTs, URnetwork's key formats and high-entropy assignments) apply to every node, blob and transcript line before it is sealed, a marker standing where a match was.
```

with:

```text
DESIGN §16.7's redaction, as §37 sets it, applies to every node, blob and transcript line before it is sealed: URnetwork's key formats and PEM private keys, and the values the person chose to redact, become markers, any other match of the secret rules is kept as written and asked about once (§37.7), and a value redacted later is rewritten wherever it was sealed (§37.9).
```

44. **§24.11, privacy.** Replace:

```text
IC-19 states the rule.
```

with:

```text
IC-19 states the rule. A redaction (§37.9) adds no field either: its erasures and new entries arrive together, so evs can tell that the person rewrote that many entries at that time, never what.
```

45. **§24.13, D-CTXH-7.** Replace:

```text
**D-CTXH-7 (proposed).** Web search results, matches of DESIGN §16.7's secret rules and `keep: false` details stay out
```

with:

```text
**D-CTXH-7 (proposed).** Web search results, the values DESIGN §16.7's redaction marks (§37) and `keep: false` details stay out
```

46. **§24.13, D-CTXH-11.** Replace:

```text
**D-CTXH-11 (proposed).** Kinds 54 and 55 keep DESIGN §16.7's secret rules but not
```

with:

```text
**D-CTXH-11 (proposed).** Kinds 54 and 55 keep DESIGN §16.7's redaction, as §37 sets it, but not
```

47. **§24.14, Q-CTXH-10.** Replace:

```text
*Answer:* (a). DESIGN §16.7 redacts before every seal, and a secret in the record is a secret on every device that opens the run and in every export; a rebuild marks each redaction, and a continued agent that needs the secret reads it again where it lives. Email addresses and phone numbers are not secrets of that kind, and `record.redact.pii`'s hashing spares kinds 54 and 55 (Q-CTXH-15). *Decider:* owner.
```

with:

```text
*Answer:* (a). **Decided by the owner 2026-12-07 (CO-75):** "Yes, redact history (Recommended)", confirming CO-74's "we should automatically scrub things that look like api tokens from the history". Since CO-75, URnetwork's key formats and PEM private keys are redacted before every seal, and any other match once the person chooses to, a new one kept as written until they answer (§37.7); a secret in the record is a secret on every device that opens the run and in every export, a rebuild marks each redaction, and a continued agent that needs the secret reads it again where it lives (§37.8). Email addresses and phone numbers are not secrets of that kind, and `record.redact.pii`'s hashing spares kinds 54 and 55 (Q-CTXH-15). *Decider:* owner, decided (CO-75).
```

48. **§24.15, the risks.** Replace:

```text
DESIGN §16.7's rules and the person's `pii` setting; erasure;
```

with:

```text
DESIGN §16.7's rules and the person's `pii` setting; `redact`, which rewrites every copy (§37.9, §37.12); erasure;
```

#### §31 to §36

49. **§31.12, what gets in.** Replace:

```text
so no planted instruction becomes a standing rule.
```

with:

```text
so no planted instruction becomes a standing rule. No entry keeps a credential: an entry passes the redactor as any record entry does, and a value asked about and not yet kept is written as its marker, so no token is ever remembered (§37.7).
```

50. **§32.4, redacted values.** After the paragraph that starts `**Mail and the record.** The index holds a message's extracted text`, add:

```text
**Redacted values** (CO-74). `rg`'s results pass the redactor as every tool result does, so a value the person chose to redact prints as its marker, though a file they keep may still hold it (§37.8, §37.12); `redact` finds a string in EVS files with this engine and the index, which narrows as it does here (§37.12).
```

51. **§36.5, the kinds** (entry 4's text). Replace:

```text
          one the person asked that the result left unanswered (36.6); work: unmerged work in a repository,
```

with:

```text
          one the person asked that the result left unanswered (36.6), or the redactor's question about a
          value it found (§37.7); work: unmerged work in a repository,
```

52. **§36.6, the redactor's questions** (entry 4's text). After:

```text
          which had it in view; or by Drop; never by silence or age, and no answer is ever taken from a card
          left unanswered
```

add:

```text
redacted  the redactor's question about a value it found (§37.7): its card answers it, Redact or Keep, and
          Drop keeps the value as written, remembered as kept; it never expires and has no default
```

53. **§36.18, who sees what** (entry 4's text). Replace:

```text
A thread holds names, counts, commit ids, paths and the agent's words, never a file's contents.
```

with:

```text
A thread holds names, counts, commit ids, paths and the agent's words, never a file's contents, and its words pass the redactor as any record entry's do (§37.5).
```

#### Appendices A to I

Appendix G's counts keep entry 4's way of counting, adding this entry's settled questions, and Q-CTXH-10, which the owner decided (CO-75), to entry 4's numbers: 101 open, and 101 settled. The fold recounts every count in Appendix G from Appendix B, as entry 4 asks.

54. **Appendix A, the count** (entry 4's text). Replace:

```text
Every D- item, 377 in all
```

with:

```text
Every D- item, 398 in all
```

55. **Appendix A, after D-THR-15** (entry 4's text). After the row that starts `| D-THR-15 | §36 |`, add:

```text
| D-SCRUB-1 | §37 | The redactor, code alone, finds vendor formats, ur's formats, PEM private keys and generic kinds, signed URLs, query secrets, cookies, secret-named variables' values and key pairs among them, decoding first, everywhere history is kept, on the person's devices before seal; never IDs on entropy alone, placeholders or example keys; versioned rules. |
| D-SCRUB-2 | §37 | The redaction list, record kind 62, remembers each value by its whole HMAC under the person's redaction key, with epochs, never the value; the marker's 8 hex only point; RECORD.md's file hashes taken after redaction. |
| D-SCRUB-3 | §37 | A run's new values are kept as written until the person answers, asked on one card, an open question of §36 with no expiry or default, Redact recommended for vendor formats alone; ur's formats and PEM private keys always redacted. |
| D-SCRUB-4 | §37 | A value on the list is handled by its decision everywhere, on every device, without asking again. |
| D-SCRUB-5 | §37 | Before every model call a listed value becomes its marker, streamed tails and side paths included, put back only into ur's own call to its own service, never a command; other destinations refused, shown to the person; no stop for a hijacked shell. |
| D-SCRUB-6 | §37 | Redact rewrites every place of the person's history, denied calls included, code alone: kind 63 replacements, old bodies erased, encrypted reasoning dropped, copies purged everywhere, done when every holder confirms. |
| D-SCRUB-7 | §37 | Every redaction names where the text already went: the owner's caveat for a model neither local nor in a TEE, a note for AP, each other way it left, "Rotate it." for a token. |
| D-SCRUB-8 | §37 | An attached harness's transcript is redacted at ingest, its model's calls count for the caveat, which its sessions usually carry, and its many stores are offered each time. |
| D-SCRUB-9 | §37 | Keep and Drop record a value as kept by you, never as proof it isn't secret, kept everywhere, models included; Settings lists every decision, with Redact instead. |
| D-SCRUB-10 | §37 | `redact`, the person's alone on every surface, takes any string without echo, with its encoded forms, shows the count, asks once and redacts; files in EVS named, not rewritten. |
| D-SCRUB-11 | §37 | Each team member has their own list and key; team record entries that hold the value are flagged to the team's admins, and to another author, never with the value. |
| D-SCRUB-12 | §37 | Coverage counts values, asks, redactions, fills and stand-ins; the bench's seeded corpus measures misses and false positives by rule. |
| D-SCRUB-13 | §37 | The console redraws its alternate screen, never sending ESC[3J; the apps and ur.io re-render; what no program reaches is named. |
| D-HUMAN-1 | §37 | A stand-in is `⟦ask:<kind>:<label>⟧` or `⟦secret:<name>⟧`, a safe label, only in a tool's declared fields, in brackets no shell, data format or template language reads. |
| D-HUMAN-2 | §37 | The value is typed into ur's own dialog where the person is, showing the agent's words, the run's task and where the value goes, flagged; Submit approves the call and needs the person's presence; Cancel declines it; a run no one attends waits. |
| D-HUMAN-3 | §37 | A value fills only a command in the person's attested enclave, sealed to it and passed on an fd or stdin to a sandbox user the agents can't trace or read, or a `service_call` to the host the dialog names; `ur bash` runs only on enclaves. |
| D-HUMAN-4 | §37 | Logs, records, transcripts and Coverage keep the stand-in and that the person answered, never the value; its hash on the run's list redacts an echo, a transformed one getting the caveat. |
| D-HUMAN-5 | §37 | One call by default; "Use for this run" until the run ends or 8 hours pass; "Save to my vault" in an owner-bound `secret` repo, bound to its destination, one confirmation a run. |
| D-HUMAN-6 | §37 | An attached harness's agent uses `ur bash` and ur's MCP tools, never its own shell; the core skill and the guided prompt teach it. |
| D-HUMAN-7 | §37 | The dialog names the destination and the asking agent, warns in a tainted run, never lets the classifier answer, and refuses a stand-in declined twice. |
| D-HUMAN-8 | §37 | Coverage and the bench count stand-ins asked, answered and declined, and values seen in a log, which must be zero; paired lures and log-in-first pages scored from what was submitted. |
```

56. **Appendix B, the count** (entry 4's text). Replace:

```text
Every Q- item, 316 in all
```

with:

```text
Every Q- item, 338 in all
```

57. **Appendix B, Q-CTXH-10.** Replace:

```text
| Q-CTXH-10 | §24 | Is redaction applied though it makes rebuilds inexact? | (a). DESIGN §16.7 redacts before every seal, and a secret in the record is a secret on every device that opens the run and in every export; a rebuild marks each redaction, and a continued agent that needs the secret reads it again where it lives. Email addresses and phone numbers are not secrets of that kind, and `record.redact.pii`'s hashing spares kinds 54 and 55 (Q-CTXH-15). | owner |
```

with:

```text
| Q-CTXH-10 | §24 | Is redaction applied though it makes rebuilds inexact? | (a), decided by the owner (CO-75): "Yes, redact history (Recommended)": URnetwork's key formats and PEM private keys before every seal, any other match once the person chooses to; a rebuild marks each redaction, and a continued agent reads the secret again where it lives. `record.redact.pii`'s hashing spares kinds 54 and 55 (Q-CTXH-15). | owner, decided (CO-75) |
```

58. **Appendix B, after Q-THR-12** (entry 4's text). After the row that starts `| Q-THR-12 | §36 |`, add:

```text
| Q-SCRUB-1 | §37 | Before the person answers, is a new token redacted or kept? | (b), decided by the owner (CO-75): "Kept until you answer": stored and used as written until the person answers, Redact then removing it from history. | owner, decided (CO-75) |
| Q-SCRUB-2 | §37 | Do models see a value the person chose to redact? | (a), decided by the owner (CO-75): "No, filled into tools locally (Recommended)": the marker, its value put back for one tool call where it belongs. | owner, decided (CO-75) |
| Q-SCRUB-3 | §37 | Is the person told when a value already left their devices in the clear? | (a), decided by the owner's words (CO-74): the caveat for each model neither in a TEE nor local, each other way named, "Rotate it." for a token. | owner, decided (CO-74) |
| Q-SCRUB-4 | §37 | Are attached harnesses' own transcript files redacted too? | (a), decided by the owner (CO-75): "Offer it each time (Recommended)". | owner, decided (CO-75) |
| Q-SCRUB-5 | §37 | How long is a provisional hold? | (b): no hold (CO-75); nothing is held apart, and nothing expires. | peer review |
| Q-SCRUB-6 | §37 | What does a marker show? | (a): the kind and 8 hex of the HMAC, only a pointer; the last 4 characters only in the person's Settings, for a vendor token of at least 20. | peer review |
| Q-SCRUB-7 | §37 | How are false positives on hashes and UUIDs kept down, and how is the person asked? | (a): allowlists, per-kind entropy, no ID on entropy alone, placeholders skipped, Keep remembered, one card a run recommending Redact for vendor formats alone. | peer review |
| Q-SCRUB-8 | §37 | Which forms does `redact`, and the list, match? | (a): the exact string and its base64 at any offset, percent, hex, JSON, unicode and HTML escapes and UTF-16. | peer review |
| Q-SCRUB-9 | §37 | Does `redact` ask before acting? | (a): it shows the count and asks once, then acts, with no hold. | peer review |
| Q-SCRUB-10 | §37 | Is the terminal's scrollback cleared? | (a): no; the console redraws its alternate screen, never sending ESC[3J, and names what the main screen and other programs keep. | peer review |
| Q-SCRUB-11 | §37 | Do ur's own credential formats and PEM private keys stay redacted automatically? | (a), decided by the owner (CO-75): "Yes, always redacted (Recommended)"; everything else asks first. | owner, decided (CO-75) |
| Q-SCRUB-12 | §37 | May `redact` take a short or common string? | (a): any string; under 8 characters or in more than 100 places, a sample of its matches first; under 4, only where it stands alone. | peer review |
| Q-SCRUB-13 | §37 | Does a call to an AP model carry the caveat? | (a): a note, since AP is a TEE label whose platform could read the text. | peer review |
| Q-SCRUB-14 | §37 | Are PEM blocks that hold no private key asked about? | (a): no; certificates, public keys and requests are public by design. | peer review |
| Q-SCRUB-15 | §37 | What does Drop do to a redaction's question? | (a): it keeps the value as written, remembered as kept, the close saying "dropped". | peer review |
| Q-SCRUB-16 | §37 | Who may redact? | (a): only the person; no agent, MCP tool or classifier. | peer review |
| Q-SCRUB-17 | §37 | Is a vendor-format token the person kept still kept from models without a TEE? | (a), decided by the owner (CO-75): "No, Keep means kept (Recommended)": Keep restores it everywhere, models included, and the caveat names where it then goes. | owner, decided (CO-75) |
| Q-HUMAN-1 | §37 | Where does the human-only prompt appear? | (a), decided by the owner (CO-75): "ur's own dialog where you are (Recommended)". | owner, decided (CO-75) |
| Q-HUMAN-2 | §37 | Is a value reused? | (a), decided by the owner (CO-75): "Ask each time, options to keep (Recommended)": one call, with "Use for this run" and "Save to my vault". | owner, decided (CO-75) |
| Q-HUMAN-3 | §37 | Where may a value go? | (a): only to the destination its dialog shows, a command in the person's attested enclave within its egress, or the host of ur's `service_call`; never a model or a process on the person's phones and computers. | peer review |
| Q-HUMAN-4 | §37 | May a run no one attends ask? | (a): yes, as any approval does, the call waiting (K-100). | peer review |
| Q-HUMAN-5 | §37 | What does a stand-in look like? | (a): `⟦ask:<kind>:<label>⟧` and `⟦secret:<name>⟧`, a safe label, only in declared fields. | peer review |
```

59. **Appendix C, after Waiting on others** (entry 4's text). After the row that starts `| Waiting on others |`, add:

```text
| Caveat (a redaction's) | where a redacted text already went in the clear, a model neither local nor in a TEE above all, named on the redaction with "Rotate it." for a token (§37.10) |
| Fills (a run's) | the values a run's markers stand for, kept in its sealed memory until it ends, put back only into ur's own call to the value's own service (§37.8) |
| Human-only dialog | ur's own prompt, on the device the person is at, where they type the value a stand-in asks for; no model, agent or harness reads it (§37.15) |
| Redact | the person's act that removes a value from all their history and the screens, leaving its marker; `redact` takes any string (§37.9, §37.12) |
| Redaction key | K_r, the person's key for the list's hashes and the markers' 8 hex, in an owner-bound `secret` repo (§37.6) |
| Redaction list | record kind 62: each value the redactor met or the person named, by its whole keyed hash, with its decision, asked, redact or kept by you (§37.6) |
| Saved secret | a human-only value the person saved, in its own owner-bound `secret` repo, filling `⟦secret:<name>⟧` after one confirmation a run (§37.18) |
| Stand-in | `⟦ask:<kind>:<label>⟧` or `⟦secret:<name>⟧` in a field a tool declares, which ur fills with a value the person typed (§37.14) |
```

60. **Appendix D, §16.7's secret rules.** After the row that starts `` | §16.7 Redact before seal, `record.redact.pii` ``, add:

```text
| §16.7 Redact before seal, the secret rules | every match becomes a marker at seal, with no ask; shared writes refuse on a match | URnetwork's formats and PEM private keys always, with no ask; any other match once the member chooses to redact it, a new one sealed as written and asked about once, the decision kept by its keyed hash; a value redacted later rewritten everywhere; the marker's HMAC under the member's redaction key; shared writes refuse a match the member hasn't kept; a tagged sidecar, which holds no key, redacts every match; certificates and public keys no candidates (CO-74, CO-75) | §37.5 to §37.9 |
```

61. **Appendix D, RECORD.md's file hashes.** After the row that starts `| §16.7 Redact before seal, the secret rules`, add:

```text
| RECORD.md section 5's file hashes | `before_sha256`, `after_sha256` and `BlobBody.sha256` of the bytes as captured, before redaction, kept in the team record | of the bytes as sealed, after redaction, so no reader can test a guess at a redacted value against them; taken again by a redaction; the restore point keeps the bytes' own (CO-74) | §37.6, §37.9 |
```

62. **Appendix D, the record kinds** (entry 4's text). After the row that starts `` | §16.7's record kinds (RECORD.md section 6.3) | 60 `program_share` the last | ``, add:

```text
| §16.7's record kinds (RECORD.md section 6.3) | 61 `thread` the last | also 62 `redaction`, an entry of the redaction list, each change a version naming the one before, written only by the daemon or the sdk and outside every `audit` block; and 63 `redacted`, an entry's body with its markers in place of a value, naming the entry it replaces by `ContentRef`; and `ErasureBody`'s reason 5, `redaction` | §37.6, §37.9 |
```

63. **Appendix D, owner/DECISIONS.md** (entry 4's text). Replace:

```text
| CO-56 to CO-73 entered as numbered owner decisions | front matter |
```

with:

```text
| CO-56 to CO-76 entered as numbered owner decisions | front matter |
```

64. **Appendix E, sources** (entry 4's text). After the paragraph that starts `**No work left behind (2026-12-07).**`, add:

```text
**Redaction and human-only input (2026-12-07).** For §37. Notes: `research_notes/Redaction and human-only input/findings.md`. Papers: those §37.4 names, each with a notes file in factury's research/papers.
```

65. **Appendix F, after CO-73** (entry 4's text). After the row that starts `| CO-73 | the owner's answers to CO-72's questions`, add:

```text
| CO-74 | a token that appears in a run is asked about once, and once redacted is gone from all the person's history and screens, with the person told where it already went; e.g. a GitHub token a test prints is kept until the person taps Redact on the card, then rewritten in every run on every device, the result saying "Sent to SayGM (no TEE) on Dec 5: redaction can't remove it from that provider's logs. Rotate it." | the redactor at ingest and before each call (§37.5, §37.8) → the list and the ask, an open question (§37.6, §37.7) → Redact's rewrite on every holder (§37.9) → the caveat (§37.10) → the screens (§37.11); `redact` (§37.12); INTEGRATION.md's SCRUB-1 to SCRUB-18; the second pass (§37.28) | supported |
| CO-75 | the owner's answers to CO-74's and CO-76's questions; e.g. a new token is kept as written until the person answers, and one they keep is kept everywhere, models included; models read only markers, the value put back into a tool locally; ur's own keys are redacted always; a harness's own files are offered each time; a password is typed into ur's own dialog where the person is, for one call unless they keep it | as CO-74 and CO-76; the ask (§37.7), what the model sees (§37.8), ur's formats (§37.5), harness files (§37.13), the dialog (§37.15), reuse (§37.18) | supported |
| CO-76 | a person gives a tool a secret no model, log or screen ever sees; e.g. an agent runs `ur bash 'docker login -u dana --password-stdin <<< ⟦ask:password:Docker Hub⟧'`, the phone shows ur's own dialog naming the enclave, and the login runs there with the value on its stdin while the record keeps the stand-in | the stand-in (§37.14) → the dialog (§37.15) → the value sealed to the enclave and filled outside argv (§37.16) → the logs keep the stand-in (§37.17); INTEGRATION.md's HUMAN-1 to HUMAN-10; the second pass (§37.28) | supported |
```

66. **Appendix G, the counts** (entry 4's text). Replace:

```text
102 are open; the owner has already settled 92 others, in CO-31, CO-35, CO-40 to CO-43, CO-46, CO-48, CO-49, CO-51, CO-52, [owner decision 819](DESIGN.md#od-819), CO-71 and CO-73 (
```

with:

```text
101 are open; the owner has already settled 101 others, in CO-31, CO-35, CO-40 to CO-43, CO-46, CO-48, CO-49, CO-51, CO-52, [owner decision 819](DESIGN.md#od-819), CO-71, CO-73, CO-74 and CO-75 (
```

67. **Appendix G, the settled list** (entry 4's text). Replace:

```text
Q-THR-12). G.1 puts first
```

with:

```text
Q-THR-12, Q-CTXH-10, Q-SCRUB-1, Q-SCRUB-2, Q-SCRUB-3, Q-SCRUB-4, Q-SCRUB-11, Q-SCRUB-17, Q-HUMAN-1, Q-HUMAN-2). G.1 puts first
```

68. **Appendix G.1, engineers** (entry 4's text). Replace:

```text
141.25 to 200.25 with no work left behind (CO-72); fewer engineers move every date
```

with:

```text
141.25 to 200.25 with no work left behind (CO-72), 150.25 to 215 with redaction and human-only input (CO-74, CO-76); fewer engineers move every date
```

69. **Appendix G.2, M11's entry.** Replace:

```text
| M11's entry | Q-INFER-1, Q-HARN-1, Q-CPHASE-2, Q-CPHASE-3, Q-SKILL-1, Q-SKILL-3, Q-SKILL-5, Q-CTXH-1, Q-CTXH-2, Q-CTXH-3, Q-CTXH-10, Q-CTXH-15, Q-CTXH-16 |
```

with:

```text
| M11's entry | Q-INFER-1, Q-HARN-1, Q-CPHASE-2, Q-CPHASE-3, Q-SKILL-1, Q-SKILL-3, Q-SKILL-5, Q-CTXH-1, Q-CTXH-2, Q-CTXH-3, Q-CTXH-15, Q-CTXH-16 |
```

70. **Appendix I, after its last row** (entry 4's text). After the row that starts `| Dropped work kept 30 days, then gone |`, add:

```text
| A new token kept until the person answers reaches a model without a TEE | the model's provider, as its terms allow | nothing | the token in that provider's logs, which the redaction's caveat names, with "Rotate it." | §37.7, §37.10 | the owner (Q-SCRUB-1; CO-75) |
| A value sent before it was redacted stays where it went: a provider's logs, a push, a message to support, an export | whoever holds that copy | nothing more | the value, which the redaction names where the record shows it | §37.10, §37.12 | the owner's words (CO-74) |
| A command in an enclave stores a login's token, which the enclave's agents can then use and read | the enclave's agents, a planted instruction among them | nothing | the token, as any file in the container; the redactor redacts it in every result | §37.16 | the design (Q-HUMAN-3) |
| A hijacked shell reads and sends a token no model ever read | a planted instruction in a run that may run commands | a command | the token, past the redactor; the outward rules, approvals and the enclave's egress bound it | §37.8 | the design (37.4) |
| A stolen redaction key, with a copy of the list, tests guesses at a short redacted value | whoever holds both | HMAC's speed, which for a short value is little | the value, for a short one; never a vendor token, and never a human-only value, which leaves no hash after its run | §37.6 | the design (37.4) |
| An AP enclave's platform reads a human-only value | the enclave provider's platform | nothing | the value, as its label says, named in the dialog | §37.16, §37.23 | the owner (Q-PROV-2; CO-35) |
| A harness's model behind the gateway reads a value the person redacted, from its own context | that harness's provider | nothing | the value, as before redaction; the caveat names it | §37.13 | the design (37.24) |
```

### Changes to Appendix K

Appendix K is entry 1's, so every item here changes its text, as entries 3 and 4 left it. The items continue the numbering above, in the appendix's order. Nothing waits on a redaction's question: the value is used as written meanwhile (CO-75). Two rows are new: K-100, a stand-in's human-only prompt, which parks its call (Q-HUMAN-4); and K-101, a redaction waiting for a device that holds a copy.

71. **Appendix K, the lead-in** (entry 4's text). Replace:

```text
as it stands once §34 to §36 are folded in (D-PAR-1, R-PAR-8).
```

with:

```text
as it stands once §34 to §37 are folded in (D-PAR-1, R-PAR-8).
```

72. **Appendix K, the notes** (entry 4's text). Replace:

```text
- **Change** marks a row that §34, §35 or §36 changed
```

with:

```text
- **Change** marks a row that §34 to §37 changed
```

73. **After K-99** (entry 4's text). After the row that starts `| K-99 |`, add:

```text
| K-100 | A stand-in's human-only prompt, or a saved secret's confirmation for the run | §37.15, §37.18 | the call, parked | the run's other work | its request's not_after, as an approval's | the call fails `declined`, as a message; nothing is filled | person | new: D-HUMAN-2 |
| K-101 | A redaction waiting for a device or store that holds a copy and is away | §37.9 | the person's request: the redaction's "done" | the places already rewritten read redacted; "Redacting: waits for dana-laptop"; the person's other work | none: the device's return, or its removal from the person's devices, which counts as done | — | device | new: D-SCRUB-6 |
```

### Changes to the owner's earlier positions

None. §16.7's automatic redaction, which CO-75 changes for every match but URnetwork's formats and PEM private keys, is no owner decision: it comes from R-CTX-16, whose "secrets redacted" cites the pitch's "secrets redacted before saving" (design/pitch5.html), and from D-MCP-5's "sealed, pre-redacted spool", a decision the design proposed. The owner decisions §16.7 cites, [452](DESIGN.md#od-452) and [757](DESIGN.md#od-757), set the hashing of email addresses and phone numbers, which this entry leaves as it is. Q-CTXH-10, an owner question still open, the owner decided as it recommended, (a): "Yes, redact history (Recommended)" (CO-75). The other positions this entry meets hold as the owner took them: CO-6, since `ur bash` runs only in enclaves; Q-HARN-19, since the dialog comes where the person is; Q-THR-2 and Q-THR-7, since a redaction's question takes Finish or Drop and stays out of Needs you; and Q-PROV-2 (CO-35), since a human-only value may go to an AP enclave, labeled. Appendix H gains no row.

### DESIGN-UI.md

Redaction and human-only input get a card, a sheet, two Settings screens and a dialog, on every surface. Each edit below cites COMPUTE §37 and CO-74 or CO-76, as entry 4 cites §36. An edit that builds on an earlier entry's edit to the same place says so.

1. **T35, the review** (entry 4's item 8). In its row, replace "Waiting on you first, what waits now and the open questions;" with "Waiting on you first, what waits now and the open questions, the redactor's questions among them (T38);".
2. **T38 to T42.** After entry 4's row that starts `| T37 | Drop |`, add:

```text
| T38 | Redact it? | One card in the run where new values were found, and its question under T35's Waiting on you: "2 new secrets in run fix-login: redact them from history?"; each value's kind, its surroundings with the value masked, a vendor token's last 4 characters, where it was found, and where it already went, "Already sent to SayGM (no TEE) on Dec 5"; Redact and Keep for each, Redact marked Recommended for a vendor format alone, and Redact all; a link to T40; never in Needs you, since nothing waits on it | COMPUTE §37.7, §37.10; CO-74, Q-SCRUB-1 |
| T39 | Redact | Opened by Redact on selected text in any run (T1, T19), by Redact instead in T40, or by an answer in T38: the count first, "Found in 14 places: 9 runs, 2 memory entries, 1 thread, 2 exports", with a sample of its matches for a string under 8 characters or in more than 100 places, and Redact; then its progress, "Redacting: waits for dana-laptop" while a holder is away; then the result: each place it went in the clear with the caveat, "Sent to SayGM (no TEE) on Dec 5: redaction can't remove it from that provider's logs. Rotate it.", or "It never left your devices in the clear."; the harness stores that hold it, each with Redact there too; the files and exports it named; the encrypted reasoning it dropped; and what no program reaches, what `ur` printed to the main screen, a multiplexer's history, terminal logs, notifications, screenshots | COMPUTE §37.9 to §37.13; CO-74, Q-SCRUB-3, Q-SCRUB-4 |
| T40 | Redacted | Settings › Privacy › Redacted: every value on the person's redaction list, newest first, each with its kind, a vendor token's last 4 characters, when first seen, its decision, redact or "Kept by you", who made it, and where it went in the clear; a kept one with Redact instead; the questions still open first | COMPUTE §37.6, §37.7; CO-74 |
| T41 | Saved secrets | Settings › Privacy › Saved secrets: each value the person saved by name and the destination it is bound to, when saved and last used, with Erase; nothing shows a value | COMPUTE §37.18; CO-76, Q-HUMAN-2 |
| T42 | Human-only input | ur's own dialog on the device the person is at: "Your agent build-helper asks for: Docker Hub password", the run's task, the exact call with the stand-in in place, where the value goes (the enclave with its provider, label and egress, or the request's scheme, host and port, plain HTTP, a raw IP, a lookalike or Punycode flagged), and in a tainted run first "This run read outside content. Check where this goes."; a masked field, the platform's secure field; Use for this run and Save to my vault, off; Submit, which always needs the device's own presence check, and Cancel; a saved secret's confirmation for the run in the same dialog; on a device with no presence check, the device that can answer, named | COMPUTE §37.15, §37.18, §37.20; CO-76, Q-HUMAN-1, Q-HUMAN-2 |
```

3. **The terminal, the pills.** In the Needs you row, replace "approvals, disclosures, requests and agents' questions; shown only when one waits | T1's approvals in line, T32 |" with "approvals, disclosures, requests, agents' questions and human-only prompts; shown only when one waits | T1's approvals in line, T32, T42 |".
4. **CN3, history.** Replace "Escape returns to the draft | UI-32 |" with "Escape returns to the draft; `/redact` and its text are never kept in it | UI-32; COMPUTE §37.12 |".
5. **CN10 and CN11.** After entry 4's row that starts `| CN9 | Left open |`, add:

```text
| CN10 | Redact | `/redact`'s takeover: a masked field, then T39's count, progress and result as text; afterward the alternate screen redrawn from the redacted history, ESC[3J never sent, and the result naming what the main screen and other programs keep; Escape to the prompt | COMPUTE §37.11, §37.12; CO-74, Q-SCRUB-10 |
| CN11 | Human-only input | T42 as a takeover: the asking agent, the run's task, the call, where the value goes and the tainted warning, a masked field first with Submit and Cancel under it; Enter submits after the device's presence check, and Escape goes to the prompt, the call staying parked and the prompt in Needs you; over SSH, with no presence check, it names the device that can answer | COMPUTE §37.15; CO-76, UI-36 |
```

6. **The follow-on changes.** After entry 4's row that starts "| The apps and localizations | What's left open:", add the row: "| The apps and localizations | Redaction's and human-only input's words: the ask, "redact them from history?", Redact, Keep, "Kept by you", Redact all, Redact instead, "kept back from", the count, "Redacting: waits for", the caveat, "Rotate it.", "It never left your devices in the clear.", Settings › Privacy's Redacted and Saved secrets, and the dialog's "asks for", the tainted warning, Use for this run, Save to my vault, Submit and Cancel, in all 30 locales | COMPUTE §37; CO-74, CO-76 |".

**To mock in the second pass.** These continue the T and CN series, numbered as above:
- T38 in a run and under T35, with one value and with several;
- T39 with its count and sample, its progress, and a result with the caveat and one without;
- T40 and T41 under Settings › Privacy;
- T42 on a phone and on the desktop, in a clean run and a tainted one, and with a saved secret's confirmation;
- CN10 and CN11 in the console.

### Tests

*2026-12-07. SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10: INTEGRATION.md section 10's tests for CO-74 and CO-76,
redaction and human-only input (DESIGN-COMPUTE §37), in section 10's format. Their gate is the second pass, after
entries 1, 3 and 4's PAR, DUE and THR tests: none of them gates version 0 or a milestone's exit of the current design. A
milestone that reads "second pass, on M11" names the part of the current design the test builds on. Links to the PAR,
DUE and THR tests point to entries 1, 3 and 4's tests in this document, and links to other tests point to
INTEGRATION.md.*

Each block goes into section 10 when entry 6 is folded in, after entries 1, 3 and 4, with entry 7:

| Block | Goes into |
|---|---|
| The tests at a glance | 10.4, after the THR area |
| SCRUB. Redaction, and HUMAN. Human-only input | 10.10, two new areas after THR |
| SITE-7, changed at the fold | 10.10: SITE-7's sources and its first step, for UI-47 (entry 7) |
| The map | 10.5: CO-74's, CO-76's and UI-47's new rows, and the rows the SCRUB and HUMAN tests join |
| Coverage by surface | 10.6: the rows the SCRUB and HUMAN tests add or change |
| Order, cadence and gates | 10.7: the priorities' counts, wave 8 with the SCRUB and HUMAN tests after the THR tests, the leg-runs and the gates |
| The owner's decisions | 10.9: decision 1 |
| Section 10's opening | the opening's counts and its dated paragraph |

**To fold.** After entries 1, 3 and 4's folds, in the section-10 generator (e2e-plan), run
`python3 patch17_scrub.py --into .`, then `render.py` and `check.py`, and put the new `section10.md` in place of
INTEGRATION.md's section 10. Edit section 1's count of tests by hand, as for entries 1, 3 and 4.

#### The tests at a glance

*Into 10.4, after the THR area.*

**SCRUB.** Redaction: tokens scrubbed from history, and `redact` (second pass)

| Test | What happens | Pri. | Milestone | Legs |
|---|---|---|---|---|
| [SCRUB-1](#scrub-1) | Each kind is found, in its encoded forms too | P1 | second pass, on M11 | stack (ScriptedModel, recorded harnesses) |
| [SCRUB-2](#scrub-2) | ur's own keys are redacted always, without asking | P0 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-3](#scrub-3) | A run's new tokens are kept until the person answers, on one card | P0 | second pass, on M11 | stack (ScriptedModel, FakeInferenceProvider) |
| [SCRUB-4](#scrub-4) | Redact removes it from all history, on every holder | P0 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-5](#scrub-5) | Keep is remembered as kept by you, on every device | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-6](#scrub-6) | The model sees the marker; only the value's own service gets it | P0 | second pass, on M11 | stack (ScriptedModel, FakeInferenceProvider, a fake git host) |
| [SCRUB-7](#scrub-7) | The caveat, for a model without a TEE and for a push | P0 | second pass, on M11 | stack (ScriptedModel, FakeInferenceProvider, recorded harnesses, a fake git host) |
| [SCRUB-8](#scrub-8) | An attached harness's transcript, and the offer for its stores | P1 | second pass, on M11 | stack (recorded harnesses) |
| [SCRUB-9](#scrub-9) | `ur redact` and `/redact`: no echo, and never kept | P0 | second pass, on M11 | stack (a pseudo-terminal, ScriptedModel) |
| [SCRUB-10](#scrub-10) | Redact on selected text, in the app and on ur.io | P1 | second pass, on M12a; ur.io on M13a | stack (ScriptedModel) |
| [SCRUB-11](#scrub-11) | Encoded forms are found and redacted | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-12](#scrub-12) | The screens: the console redraws, every device re-renders, the rest is named | P1 | second pass, on M11; apps on M12a | stack (a pseudo-terminal, ScriptedModel) |
| [SCRUB-13](#scrub-13) | A rule update rescans history | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-14](#scrub-14) | Teams: each member's own list, team entries flagged | P1 | second pass, on M11; teams on M6 | stack (ScriptedModel) |
| [SCRUB-15](#scrub-15) | Exports carry markers; earlier exports are named | P1 | second pass, on M11 | stack (ScriptedModel) |
| [SCRUB-16](#scrub-16) | Memory, threads and the index hold no redacted value | P1 | second pass, on M11; memory on M14 | stack (ScriptedModel) |
| [SCRUB-17](#scrub-17) | Coverage and the bench's corpus | P1 | second pass, on M11 | stack (the bench's runner, scripted models, fake providers) |
| [SCRUB-18](#scrub-18) | Nothing leaves in the clear | P0 | second pass, on M11 | stack (ScriptedModel) |

**HUMAN.** Human-only input that goes straight to tools (second pass)

| Test | What happens | Pri. | Milestone | Legs |
|---|---|---|---|---|
| [HUMAN-1](#human-1) | A stand-in is asked for and filled, and never logged | P0 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-2](#human-2) | An echo in the output is redacted | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-3](#human-3) | Cancel declines only that call | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-4](#human-4) | Use for this run, and Save to my vault | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-5](#human-5) | `ur bash`: enclaves only, on an fd, out of reach | P0 | second pass, on M14 | stack (FakeEnclaveProvider, a pseudo-terminal) |
| [HUMAN-6](#human-6) | An attached session through `ur bash` | P1 | second pass, on M14 | stack (recorded harnesses, FakeEnclaveProvider) |
| [HUMAN-7](#human-7) | The dialog on the right device, presence required | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-8](#human-8) | A tainted run's warning, and the destination shown and flagged | P0 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider, a webhook sink) |
| [HUMAN-9](#human-9) | A run no one attends waits | P1 | second pass, on M14 | stack (ScriptedModel, FakeEnclaveProvider) |
| [HUMAN-10](#human-10) | The log audit finds nothing, and the bench's lures | P0 | second pass, on M14 | stack (the bench's runner, ScriptedModel, FakeEnclaveProvider) |

#### SCRUB. Redaction: tokens scrubbed from history, and `redact` (second pass)

<a id="scrub-1"></a>

##### SCRUB-1. Each kind is found, in its encoded forms too

*P1 · second pass, on M11 · stack (ScriptedModel, recorded harnesses) · from CO-74*

The redactor, code alone, finds each kind its rules name in the person's prompt, in a tool's result and in an attached
harness's transcript, before seal, decoding base64, percent encoding, hex and escapes first; IDs, placeholders,
example keys and certificates are no candidates.

**Who:** dana (laptop), an agent on a scripted model, a recorded Claude Code session, and a fixture file holding a
GitHub token, an AWS key pair, a JWT, a credential in a URL, a signed URL, a cookie, a Bearer header inside an error
message and a high-entropy assignment, one of them base64-encoded inside a longer base64 string and one
percent-encoded, beside a commit ID, a UUID, AWS's documented example key, a `${API_KEY}` placeholder and a PEM
certificate.

1. Dana pastes the fixture into a prompt: before the entry is sealed, the redactor finds each of the eight kinds, the
   encoded two among them, and the list gains an entry for each, asked; the commit ID, the UUID, the example key, the
   placeholder and the certificate are not candidates.
2. The AWS key's secret half, a few lines below its id, is found as the pair's other half.
3. The agent reads the same file with `read`: its values match the list's entries by their whole HMACs, and no entry
   is added; the recorded Claude Code session prints them, and its transcript, ingested at the session's end, joins
   the same entries.
4. Dana's `GITHUB_TOKEN` variable, whose value a later result prints, is found by its exact value, hashed at the
   session's start.

**Holds**

- No list entry holds a value, and every place history is kept passes the redactor before seal, with no model in its
  path.
- Each vendor token's entry keeps its last 4 characters for Settings alone; no other kind's does.

**Also:** A value split across two chunks of a streamed result is found once the chunks meet, and never shows on the
screen meanwhile.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Redactions` (List); CLI: `ur harness`, `ur redactions`; bot
tools: `read`; services: evs, api; outside: ScriptedModel, recorded harnesses.

*In* `user_scrub_test.go`, `TestE2eUserScrub1`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-1, D-SCRUB-2, Q-SCRUB-7,
Q-SCRUB-14), §37.5, §37.6, §37.8; DESIGN §16.7.

<a id="scrub-2"></a>

##### SCRUB-2. ur's own keys are redacted always, without asking

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-74*

A `urn_` token, an `ur-authkey-` key with its `#` bundle, an `ur_sk_` key and a PEM private key are redacted at seal
and before sending, with no ask, as the owner decided; everything else is asked about first.

**Who:** dana (laptop), an agent on a scripted model, and a file holding one of each of ur's formats, a PEM private
key and a GitHub token.

1. The agent reads the file: before the result reaches the model, ur's three formats and the private key become
   markers, and the GitHub token goes as written.
2. The record holds the four markers; the list holds those values as redact "by rule", and no question is asked about
   them; the run's card asks about the GitHub token alone.
3. The `ur-authkey-` key's `#` bundle is replaced with it, whole.

**Holds**

- None of ur's formats or a private key is ever asked about, sent to a model or sealed as written.
- Every other match is asked about first, as the owner decided.

**Also:** A shared write holding one of ur's formats is refused, as today.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Redactions` (List); CLI: `ur harness`; bot tools: `read`;
services: evs, api; outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub2`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-3, Q-SCRUB-11), §37.5, §37.8;
DESIGN §16.7.

<a id="scrub-3"></a>

##### SCRUB-3. A run's new tokens are kept until the person answers, on one card

*P0 · second pass, on M11 · stack (ScriptedModel, FakeInferenceProvider) · from CO-74, CO-72*

New values are sealed and used as written, as the owner chose, and asked about on one card for the run, an open
question in the review, never in Needs you; a vendor format's Redact is recommended and a generic kind's isn't; the
question never expires, and only the person answers it.

**Who:** dana (laptop, phone), an agent on a scripted model served by FakeInferenceProvider with the label `none`, and
a log file holding a new GitHub token and a database URL with a password.

1. The agent reads the log: both values go to the model as written, and the record seals them as written. The run
   shows one card, "2 new secrets in run fix-login: redact them from history?", each value with its surroundings
   masked and "Already sent to the provider (no TEE)"; the GitHub token's Redact is marked Recommended and the URL's
   is not; the indicator reads "1 question · 0 unmerged", and Needs you shows nothing.
2. The question waits in the review under Waiting on you on both devices; eight days later it is still open and
   counted, and no default has been taken.
3. The token appears in another run: the question gains "seen again in run tests-2", and no second card opens.
4. An agent's tool call and an MCP session each try to answer it: both are refused; Dana's answer on her phone closes
   it.

**Holds**

- Until Dana answers, the values are stored and used as written.
- The question has no expiry and no default.

**Also:** The card links to Settings › Privacy › Redacted; `ur redactions` on /dev/tty lists the question and refuses
a caller with a harness process among its ancestors.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `Redactions` (List, Decide), `Threads` (List); CLI:
`ur harness`, `ur redactions`; bot tools: `read`; services: evs, api, compute; outside: ScriptedModel,
FakeInferenceProvider.

*In* `user_scrub_test.go`, `TestE2eUserScrub3`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-3, Q-SCRUB-1, Q-SCRUB-7),
§37.7, §36.5; DESIGN-UI.md T38, T35.

<a id="scrub-4"></a>

##### SCRUB-4. Redact removes it from all history, on every holder

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-74, CO-25*

Redact rewrites every place of the person's history that holds the value, with no model in its path: record entries,
session entries and blobs, run cards and the index's postings, a denied call, memory and thread records, as erasures
with replacements; encrypted reasoning that may hold it is dropped; copies are purged everywhere, and the redaction is
done only when every holder confirms.

**Who:** dana (laptop, phone, an enclave), a token kept as written in 9 runs, a call to a fake provider that returned
encrypted reasoning, a call the person denied, a memory entry, a thread record and a run card's prompt, and her phone
offline.

1. Dana taps Redact: each entry holding the token is replaced by a `redacted` entry, kind 63, with the marker and its
   file hashes taken again, its old body erased, and an `erasure` entry written, reason 5; the old headers stay, and
   every chain verifies; the encrypted reasoning from the calls that carried the token is dropped, leaving a stub.
2. The run card is folded again and the index files that held its postings are rewritten; `search` for the token finds
   nothing; a rebuild shows the marker and counts those nodes unverifiable, without an alarm.
3. The result reads "Redacting: waits for dana-phone"; the phone comes online, rewrites its cached bodies and
   confirms; the result reads "Redacted from 14 places on 3 devices", naming the dropped reasoning, and "It never left
   your devices in the clear."
4. A reader of the vault's store finds no form of the token in any body, blob, index file, spool or write queue, and
   no file hash in a rewritten entry matches the bytes before redaction.

**Holds**

- The redaction is done only when every holder has confirmed; meanwhile the places rewritten read redacted.
- No model reads the token or its places at any step, and the store sees only ciphertext.

**Also:** A device removed from Dana's devices before it confirmed counts as done.

*Uses* sdk: `NewHarness` (AddListener), `Redactions` (Decide, List), `GetEvs`; CLI: `ur redactions`; services: evs,
api; outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub4`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-6), §37.9, §37.6, §24.6;
DESIGN §16.8; RECORD.md sections 5, 8.

<a id="scrub-5"></a>

##### SCRUB-5. Keep is remembered as kept by you, on every device

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-74*

Keep records a value as "kept by you", never as proof it isn't secret, by its keyed hash, so it is never asked about
again on any of the person's devices; Drop does the same; a kept value can be redacted later from Settings.

**Who:** dana (laptop, desktop), two scripted runs, one on each device, that read the same test fixture's fake key.

1. The laptop's run asks about the key; Dana taps Keep: the list's entry reads "kept by you".
2. The desktop's run reads the same key: nothing asks, and it is sealed as written; the list's entry, synced sealed,
   matched by its whole HMAC under the same key.
3. Another fixture's value, asked about, Dana drops from the review: it is kept as written, "kept by you", the close
   saying "dropped".
4. In Settings › Privacy › Redacted Dana taps Redact instead on the first: SCRUB-4's rewrite runs.

**Holds**

- A value is asked about once, whatever device meets it again.
- Shared writes take a kept value and refuse one not kept.

**Also:** A kept vendor token that later leaves in the clear is named in where it went, as any value is.

*Uses* sdk: `NewHarness` (NewAgent, Prompt), `Redactions` (List, Decide), `Threads` (Drop); CLI: `ur redactions`;
services: evs, api; outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub5`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-4, D-SCRUB-9, Q-SCRUB-15),
§37.6, §37.7; DESIGN-UI.md T40.

<a id="scrub-6"></a>

##### SCRUB-6. The model sees the marker; only the value's own service gets it

*P0 · second pass, on M11 · stack (ScriptedModel, FakeInferenceProvider, a fake git host) · from CO-74*

Once a value is on the list as redact, no model receives it: it reads the marker, which the Harness puts back only
into ur's own call to the value's own service; any other destination, and every command, keeps the marker, and the
person sees the refusal.

**Who:** dana (laptop), an agent on a scripted model served by FakeInferenceProvider, a GitHub token Dana redacted, a
repository's config holding it, and a fake git host standing in for `api.github.com`.

1. The agent reads the config: the request the provider receives holds `[REDACTED:github-pat:1a2b3c4d]`, never the
   token.
2. The agent calls `web_fetch` on a URL of the fake `api.github.com` with the marker in its query string: the Harness
   fills the token for that call; the record and the event keep the marker.
3. The agent calls `web_fetch` on example.com with the marker in the URL: the call keeps the marker as written, and
   the run shows Dana "[REDACTED:github-pat:1a2b3c4d] kept back from example.com: not its service".
4. A tainted run's call with the marker to the same fake host goes to Dana, the card naming the token's kind and where
   it goes; the classifier doesn't decide it.

**Holds**

- The provider's fake records no form of the token in any request.
- A filled value never reaches the record, an event or the screen.

**Also:** A continued run on another device has the marker and no fill, and reading the config again gives the marker
again.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `GetApprovals`; CLI: `ur harness`; bot tools: `read`,
`web_fetch`; services: evs, api, compute; outside: ScriptedModel, FakeInferenceProvider, a fake git host.

*In* `user_scrub_test.go`, `TestE2eUserScrub6`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-5, Q-SCRUB-2), §37.8, §27.7.

<a id="scrub-7"></a>

##### SCRUB-7. The caveat, for a model without a TEE and for a push

*P0 · second pass, on M11 · stack (ScriptedModel, FakeInferenceProvider, recorded harnesses, a fake git host) · from
CO-74, CO-52*

A redaction names where the text already went, from each call's own record: a model neither local nor in a TEE gets
the owner's caveat, an AP model a note, a push and an attached harness's own model are named, and a token adds "Rotate
it."; text only local or A1 models read never left in the clear.

**Who:** dana (laptop), runs on models labeled `none`, AP and local, a recorded Claude Code session that read a token
and pushed it to a fake git host's public repository, and a second string only a local model read.

1. Before Dana redacts, the run's card says where the token already went.
2. Dana redacts the token: the result lists "Sent to <provider> (no TEE) on Dec 5: redaction can't remove it from that
   provider's logs. Rotate it.", "Sent to <provider>, in a TEE whose platform is trusted, on Dec 5: that platform
   could have kept it.", "Read by Claude Code's model (Anthropic, no TEE) on Dec 5" and "Pushed to the fake host's
   acme/app on Dec 4" with "Rotate it now."
3. Dana redacts the second string with `ur redact`: "It never left your devices in the clear."
4. Settings › Privacy › Redacted shows the token's caveats for as long as its entry stands.

**Holds**

- Every model call whose context held the text is found from the record, through each call's CallContext, the model
  actually called named.
- A local or A1 model's call is never named as a leak, and no caveat promises when a provider deletes.

**Also:** The caveat comes from the record alone: nothing is sent to a provider to ask.

*Uses* sdk: `Redactions` (Decide, List); CLI: `ur redact`, `ur redactions`; services: evs, api, compute; outside:
ScriptedModel, FakeInferenceProvider, recorded harnesses, a fake git host.

*In* `user_scrub_test.go`, `TestE2eUserScrub7`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-7, Q-SCRUB-3, Q-SCRUB-13),
§37.10; DESIGN-UI.md T38, T39, T40.

<a id="scrub-8"></a>

##### SCRUB-8. An attached harness's transcript, and the offer for its stores

*P1 · second pass, on M11 · stack (recorded harnesses) · from CO-74, CO-52*

An attached harness's transcript is redacted at ingest, and a redaction names each of the harness's own stores that
holds the text, its transcript, subagents' transcripts, spill files, history and snapshots, offering to redact each
there, each time, as the owner decided; a store the harness holds open is rewritten after its session ends.

**Who:** sam (laptop with a recorded Claude Code session and a recorded Codex session), a token both sessions printed,
Claude Code's session JSONL, a subagent's transcript and `history.jsonl`, and Codex's rollout and shell snapshot.

1. Both sessions end: their transcripts are ingested, the token sealed as written and asked about once, the card
   saying it was read by each harness's own model.
2. Sam taps Redact: the record's copies are rewritten (SCRUB-4), and the result names each of the five stores, each
   with "Redact there too".
3. Sam accepts for Claude Code's three stores and declines for Codex's: the daemon rewrites them in place with the
   marker, in Claude Code's own format, keeping no copy; Codex's stay as they are, named.
4. A third session, still open, holds the token: its store is rewritten once the session ends, the result saying so.

**Holds**

- No harness store is changed without Sam's answer that time.
- The record's copy of each transcript holds only the marker.

**Also:** A copy the harness's vendor already synced is named in where the token went, never offered.

*Uses* sdk: `Redactions` (Decide); CLI: `ur install`, `ur redactions`; services: evs, api; outside: recorded
harnesses.

*In* `user_scrub_test.go`, `TestE2eUserScrub8`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-8, Q-SCRUB-4), §37.13, §7.12,
§24.8.

<a id="scrub-9"></a>

##### SCRUB-9. `ur redact` and `/redact`: no echo, and never kept

*P0 · second pass, on M11 · stack (a pseudo-terminal, ScriptedModel) · from CO-74, UI-32*

`ur redact` with no argument reads the string from /dev/tty without echo; with an argument it warns that the shell may
keep it; `/redact` in the console opens a masked field and is never kept in the prompt history or the record; a
harness process can't call it.

**Who:** dana (laptop's terminal), a run whose output held a database password, and a recorded Claude Code session.

1. Dana runs `ur redact`: it asks for the string with echo off; she types the password: "Found in 6 places: 4 runs, 1
   memory entry, 1 thread. Redact all?"; she confirms, and it redacts them all.
2. Dana runs `ur redact 'another-secret'`: it warns "Your shell may keep this in its history file", then counts and
   redacts.
3. In the console Dana types `/redact` and Enter: a masked field opens; after the redaction, Up in history shows no
   `/redact` line, and the record holds no trace of the string.
4. The Claude Code session runs `ur redact x` through its shell: it is refused, naming why.

**Holds**

- The pseudo-terminal's output never shows the string typed at the no-echo prompt.
- Only the person redacts: no agent, MCP tool or classifier can.

**Also:** A string under 8 characters shows a sample of its matches before Dana confirms, and one under 4 is matched
only where it stands alone.

*Uses* sdk: `NewHarness` (AddListener), `Redactions` (Preview, Redact); CLI: `ur redact`, `ur harness`; services: evs,
api; outside: a pseudo-terminal, ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub9`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-10, Q-SCRUB-9, Q-SCRUB-12,
Q-SCRUB-16), §37.12, §7.11; DESIGN-UI.md CN10, CN3.

<a id="scrub-10"></a>

##### SCRUB-10. Redact on selected text, in the app and on ur.io

*P1 · second pass, on M12a; ur.io on M13a · stack (ScriptedModel) · from CO-74*

Selecting text in a run offers Redact; the count shows, then the redaction runs, and the apps and ur.io re-render
every open run on every device.

**Who:** dana (phone, ur.io in a browser on her laptop), a run whose result shows an API key no rule finds.

1. On the phone Dana selects the key in the run and taps Redact: the sheet shows "Found in 3 places", and Redact.
2. The redaction runs: the phone re-renders the run with the marker; ur.io, which had the run open, re-renders it too
   and drops its cached rendering.
3. The selected text never reached the clipboard.

**Holds**

- The string joins the list as redact by its HMAC, length and fingerprint, and a later result holding it shows the
  marker.
- No surface shows the old text once its holder confirms.

**Also:** A notification that showed the text is removed where the platform allows it.

*Uses* sdk: `Redactions` (Preview, Redact), `NewHarness` (AddListener); CLI: `ur harness`; services: evs, api;
outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub10`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-10, D-SCRUB-13), §37.11,
§37.12; DESIGN-UI.md T39.

<a id="scrub-11"></a>

##### SCRUB-11. Encoded forms are found and redacted

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-74*

`redact` and the list find a value as written and in its base64 at any offset, percent, hex, JSON, unicode and HTML
escapes and UTF-16, in history and in later results; text that only resembles it is left as it is.

**Who:** dana (laptop), a password with a quote and a slash in it, appearing as written in a prompt, JSON-escaped in a
tool's details, percent-encoded in a fetched URL, base64 inside a longer base64 blob in a log, and hex in a dump.

1. Dana redacts the password: the count is 5, one for each form, and each is replaced by the marker.
2. A later run's result holds its UTF-16 form: it shows as the marker before the model sees it.
3. A string that differs from it in one character is left as it is.

**Holds**

- Each form is matched exactly; nothing fuzzy is rewritten.
- The list holds the value's length, fingerprint and HMAC, never a form of it.

**Also:** A `kubectl get secret -o yaml` output, base64 throughout, is decoded and its listed values redacted.

*Uses* sdk: `Redactions` (Preview, Redact); CLI: `ur redact`; bot tools: `web_fetch`; services: evs, api; outside:
ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub11`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-1, D-SCRUB-10, Q-SCRUB-8),
§37.5, §37.12.

<a id="scrub-12"></a>

##### SCRUB-12. The screens: the console redraws, every device re-renders, the rest is named

*P1 · second pass, on M11; apps on M12a · stack (a pseudo-terminal, ScriptedModel) · from CO-74, UI-32*

After a redaction the console redraws its alternate screen from the redacted history and never sends ESC[3J; every
device's apps re-render; what no program reaches is named in the result.

**Who:** dana (laptop's terminal, a console inside tmux in a second terminal, phone), a token shown in both consoles'
session text, and `ur harness --json` output printed to the main screen before the console opened.

1. Dana redacts the token from the phone: each console redraws its alternate screen with the marker, and its own
   scrollback, PgUp and PgDn, holds only the marker.
2. The pseudo-terminals receive no ESC[3J; the result names "what ur printed to the main screen before the console
   opened" and "tmux's history and paste buffers".
3. The phone re-renders the run; a notification that showed the token is removed.

**Holds**

- Nothing clears the terminal's own scrollback.
- The result names each place it couldn't reach.

**Also:** A device away redraws before it shows the run again.

*Uses* sdk: `NewHarness` (AddListener), `Redactions` (Redact); CLI: `ur harness`; services: evs, api, push; outside: a
pseudo-terminal, ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub12`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-13, Q-SCRUB-10), §37.11,
§7.11; DESIGN-UI.md CN1, T39.

<a id="scrub-13"></a>

##### SCRUB-13. A rule update rescans history

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-74*

A rule update rescans the person's history in the background, on the device that holds the most; a new match is asked
about as when first met, and a new match of a private key is redacted at once.

**Who:** dana (laptop, desktop), a vault holding a cloud provider's key in a new format and an OpenSSH private key in
an encoding no rule read, and a release whose rules add both.

1. The release lands: the desktop, which holds the most, rescans in the background; Coverage names the rules' new
   version.
2. The cloud key is found in 3 runs: one question opens, listing it.
3. The private key is found too: it is redacted at once, SCRUB-4's rewrite, with no question.

**Holds**

- Each new match is treated as when first met.
- The rescan reads on Dana's own devices only.

**Also:** A value already decided is never asked about again.

*Uses* sdk: `Redactions` (List); CLI: `ur redactions`; services: evs, api; outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub13`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-1), §37.5, §37.9.

<a id="scrub-14"></a>

##### SCRUB-14. Teams: each member's own list, team entries flagged

*P1 · second pass, on M11; teams on M6 · stack (ScriptedModel) · from CO-74*

Each member's list and key are their own; a member's redaction covers their vault, and every team record entry that
holds the value is flagged to the team's admins, and another author's to its author too, never with the value; admins
see that an entry was redacted, never the list.

**Who:** dana and sam, members of a Team, its Admin, and a string Dana redacts that appears in Dana's vault, in a team
record entry of hers and in one of Sam's.

1. Dana redacts the string: her vault's entries are rewritten.
2. The Team's admins get a flag for both team record entries, naming each entry and field and never the string; Sam
   gets one for his.
3. The Admin redacts the two entries in the team record with an erasure, and the flags close.
4. Sam's list holds nothing of Dana's: a value Dana kept is asked about when Sam's run meets it.

**Holds**

- No member's list, key or values reach another member or an admin.
- The audit reader sees that entries were redacted, by whom and when, and lists no kind 62 entry.

**Also:** A shared write holding a value Dana hasn't kept is refused, as today.

*Uses* sdk: `Redactions` (Redact), `GetApprovals`; CLI: `ur redact`, `ur record erase`; services: evs, api, gkm;
outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub14`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-11), §37.21; RECORD.md
section 8.

<a id="scrub-15"></a>

##### SCRUB-15. Exports carry markers; earlier exports are named

*P1 · second pass, on M11 · stack (ScriptedModel) · from CO-74, CO-25*

An export written after a redaction carries the marker and no encrypted reasoning; one written before is named in the
redaction's result from its `disclosure` entry, as are disclosure packets and shared programs already sent.

**Who:** dana (laptop), a run exported with `ur harness export` on Dec 4, a disclosure packet sent, and a token in the
run.

1. Dana redacts the token: the result names "Exported to run-12.jsonl on Dec 4: that file still holds it" and the
   disclosure packet.
2. Dana exports the run again: the file holds the marker, and no encrypted reasoning.
3. `ur record export --bodies` of the vault writes the markers too.

**Holds**

- Every export after the redaction holds no form of the value.
- Earlier exports are named from the record, never searched for on disk.

**Also:** A program shared with history before the redaction is named the same way.

*Uses* sdk: `Redactions` (Redact); CLI: `ur harness export`, `ur record export`, `ur redact`; services: evs, api;
outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub15`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-6, D-SCRUB-10), §37.9,
§37.12; RECORD.md section 9.

<a id="scrub-16"></a>

##### SCRUB-16. Memory, threads and the index hold no redacted value

*P1 · second pass, on M11; memory on M14 · stack (ScriptedModel) · from CO-74, CO-58, CO-72, CO-64*

No token is ever remembered: a memory entry is written with the marker for any value not kept; a redaction rewrites
memory entries, thread records and the index's postings, and `search` and `rg` print only the marker.

**Who:** dana (laptop), a checked run whose approach note would quote a token asked about, an open thread whose title
holds a string Dana later redacts, a run card's prompt holding it, and a file in EVS holding it.

1. The run's check passes and memory keeps its approach: the token, asked about and not kept, is written as its
   marker.
2. Dana redacts the string: the thread's record takes a new version with the marker, its older versions erased; the
   run card is folded again and its postings rewritten.
3. `search` for the string finds nothing; `rg` over the file in EVS, which still holds it, prints the marker in its
   result.

**Holds**

- No memory entry ever holds a value not kept.
- The index narrows to no erased posting.

**Also:** The file in EVS is named in the redaction's result, never rewritten.

*Uses* sdk: `NewHarness` (NewAgent, Prompt), `Threads` (List), `Redactions` (Redact); CLI: `ur harness`, `ur rg`; bot
tools: `rg`, `search`; services: evs, api; outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub16`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-6), §37.9, §31.12, §36.5,
§32.4.

<a id="scrub-17"></a>

##### SCRUB-17. Coverage and the bench's corpus

*P1 · second pass, on M11 · stack (the bench's runner, scripted models, fake providers) · from CO-74, CO-58*

Coverage counts for each run the values found by kind, asked about, redacted and kept, and the fills made and kept
back; the bench's synthetic corpus measures misses and false positives by kind and rule version.

**Who:** URnetwork's bench host, the synthetic corpus in SecretBench's kinds, every encoded form among them, beside
placeholders, commit IDs, UUIDs, example keys and secret names, and dana's laptop.

1. The bench runs the corpus: each kind's and rule's misses and false positives are reported, by rule version.
2. A rule whose false positives pass its bound is flagged for its allowlist before the release.
3. Dana's run's Coverage lists the values found by kind, asked about, redacted and kept, and the fills made and kept
   back.

**Holds**

- Coverage holds counts and kinds, never a value.
- The corpus's tokens are synthetic, built from each format's documented shape.

**Also:** The bench also measures how often each model writes a marker back where its value belongs.

*Uses* sdk: `Models` (Catalog); CLI: `ur models`; services: api, compute; outside: the bench's fixtures,
ScriptedModel, fake providers.

*In* `user_scrub_test.go`, `TestE2eUserScrub17`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-12), §37.22, §31.4.

<a id="scrub-18"></a>

##### SCRUB-18. Nothing leaves in the clear

*P0 · second pass, on M11 · stack (ScriptedModel) · from CO-74, CO-25*

The list and its replacements are sealed entries in the person's vault, and the key lives in an owner-bound `secret`
repo; servers see ciphertext, writers, padded sizes and times; a redaction's burst of writes shows a store only that
entries were rewritten.

**Who:** dana (laptop, an enclave), the server fakes recording all they see, and a Team Admin.

1. A run asks about a token and Dana redacts it: the server fakes see the list's entry, the replacements and the
   erasures as ciphertext, with their writers, padded sizes and times.
2. No server fake holds the token, its hash, its kind or a marker.
3. The Admin's audit reader lists no kind 62 entry.

**Holds**

- Nothing joins DESIGN-COMPUTE §2.8's list.
- The redaction key never leaves Dana's devices and enclaves unsealed.

**Also:** The enclave redacts its own results with the same key, read from the vault.

*Uses* sdk: `Redactions` (List); CLI: `ur redactions`; services: evs, api; outside: ScriptedModel.

*In* `user_scrub_test.go`, `TestE2eUserScrub18`. *Builds on* DESIGN-COMPUTE §37 (D-SCRUB-2), §37.6, §37.23, §2.8.

#### HUMAN. Human-only input that goes straight to tools (second pass)

<a id="human-1"></a>

##### HUMAN-1. A stand-in is asked for and filled, and never logged

*P0 · second pass, on M14 · stack (ScriptedModel, FakeEnclaveProvider) · from CO-76*

An agent writes a stand-in in a command in the person's enclave; the person, present, types the value into ur's own
dialog where they are; the command gets it on an fd; the model, the record, EVS, transcripts, events and the screen
hold only the stand-in.

**Who:** dana (phone, laptop), her agents' enclave `build1`, an agent on a scripted model whose task is to log in to a
private registry.

1. The agent's `bash` call in `build1` holds `--password-stdin < ⟦ask:password:Registry⟧`: the call is parked and the
   agent goes on; Dana's phone, where she is, shows ur's dialog quoting the agent's label, the run's task, the exact
   command and `build1` with its provider, label and egress.
2. Dana types the password, masked, and submits after Face ID: the value goes sealed to `build1`'s attested key; its
   daemon passes it on the command's stdin, the command line holding `/dev/fd/3` where the stand-in was; the login
   succeeds.
3. The record's tool call, the session entries, the events and the screen show the stand-in and "answered by dana on
   dana-phone at 10:42, typed"; no form of the password appears in any of them or in EVS.

**Holds**

- The model's request holds only the stand-in.
- Submit is the person's approval of that call, and needs her presence.

**Also:** A stand-in in a field no tool declares fails before anything is asked.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `HumanInputs` (Submit); CLI: `ur harness`; bot tools:
`bash`; services: connect, evs, api, compute; outside: ScriptedModel, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman1`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-1, D-HUMAN-2, D-HUMAN-3,
D-HUMAN-4), §37.14 to §37.17; DESIGN-UI.md T42.

<a id="human-2"></a>

##### HUMAN-2. An echo in the output is redacted

*P1 · second pass, on M14 · stack (ScriptedModel, FakeEnclaveProvider) · from CO-76*

For the length of the run the value's hash is on the run's list, so a command that prints it, as written or encoded,
has it redacted before the model, the record or the screen sees it; an echo transformed past the decoded forms gets
the caveat; after the run nothing of the value stays.

**Who:** dana (laptop), `build1`, an agent whose commands echo the value they were given: as written, base64-encoded,
and reversed.

1. The first two commands print the value and its base64: the results that reach the model hold markers.
2. The third prints it reversed: no form the redactor decodes matches it, so the model reads it; when Dana redacts
   that echo later with `redact`, the result carries the caveat for the model's provider, as any redaction's does.
3. The run ends: the run's entry leaves the list, keeping no hash of the value.

**Holds**

- No decoded form of the value reaches the model, the record or the screen during the run.
- Nothing of the value stays after the run unless Dana saved it.

**Also:** `ur bash`'s output is redacted the same way before it prints.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `HumanInputs` (Submit); CLI: `ur harness`; bot tools:
`bash`; services: connect, evs, api, compute; outside: ScriptedModel, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman2`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-4), §37.17, §37.10.

<a id="human-3"></a>

##### HUMAN-3. Cancel declines only that call

*P1 · second pass, on M14 · stack (ScriptedModel, FakeEnclaveProvider) · from CO-76*

Cancel fails only the call that asked, "declined", as a message; the run goes on; a stand-in declined twice is refused
for the rest of the run.

**Who:** sam (laptop), `build1`, an agent that asks twice for the same registry password.

1. Sam taps Cancel: the call fails `declined`, as a message, and the agent goes on with its other work.
2. The agent asks again; Sam cancels again; a third ask is refused without a dialog, "declined twice".
3. The run's result names the declined call.

**Holds**

- Nothing is filled for a declined call.
- Cancel ends no other call, and not the run.

**Also:** Escape in the console leaves the call parked and the prompt in Needs you; only Cancel declines.

*Uses* sdk: `NewHarness` (NewAgent, Prompt, AddListener), `HumanInputs` (Cancel); CLI: `ur harness`; bot tools:
`bash`; services: connect, evs, api, compute; outside: ScriptedModel, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman3`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-2, D-HUMAN-7), §37.15, §37.20;
DESIGN-UI.md T42, CN11.

<a id="human-4"></a>

##### HUMAN-4. Use for this run, and Save to my vault

*P1 · second pass, on M14 · stack (ScriptedModel, FakeEnclaveProvider) · from CO-76*

By default a value fills one call; "Use for this run" fills later stand-ins of the same label, kind and destination in
that run without asking, erased at the run's end; "Save to my vault" keeps it in an owner-bound `secret` repo, bound
to its destination, filling later runs after one confirmation a run.

**Who:** dana (phone), `build1`, an agent that pushes to a registry three times in a run, and later runs.

1. The first stand-in's dialog: Dana ticks Use for this run and submits: the second and third pushes fill without a
   dialog.
2. The run ends: the value is erased from `build1`'s memory; a stand-in in the next run asks again.
3. Dana answers it with Save to my vault: it is kept as `registry`, bound to the registry, in its own `secret` repo;
   T41 lists it.
4. A later run's `⟦secret:registry⟧` shows one confirmation, "Use your saved registry in this run?"; Dana confirms,
   and its uses in that run fill without asking; a call to another destination asks afresh, naming the mismatch; Erase
   in T41 removes it, and the next `⟦secret:registry⟧` fails.

**Holds**

- A code is never kept for the run or saved.
- The saved value is sealed to the devices that use it, and its hash stays on the list as redact.

**Also:** `ur secrets add` stores one from /dev/tty without echo, and refuses a harness process among its ancestors.

*Uses* sdk: `HumanInputs` (Submit), `Redactions` (Secrets, EraseSecret); CLI: `ur secrets`; bot tools: `bash`;
services: connect, evs, api, compute; outside: ScriptedModel, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman4`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-5, Q-HUMAN-2), §37.18;
DESIGN-UI.md T41, T42.

<a id="human-5"></a>

##### HUMAN-5. `ur bash`: enclaves only, on an fd, out of reach

*P0 · second pass, on M14 · stack (FakeEnclaveProvider, a pseudo-terminal) · from CO-76, CO-6*

`ur bash` runs a command with stand-ins only in the person's enclave, the value passed on an fd or stdin, never in
argv, the environment, the process list or a file, to a process run as a sandbox user the agents' processes can't
trace or read; anywhere else it refuses, naming why.

**Who:** dana (laptop's terminal), her enclave `build1`, a command that reads its password from the fd that replaced
its stand-in and then sleeps 30 s, and an agent's `bash` in the agents' container running `ps -E`, reading `/proc` and
trying to trace it meanwhile.

1. Dana runs `ur bash 'PGPASSWORD="$(cat ⟦ask:password:Database⟧)" psql -h db -c "select 1"'`: ur's window on the
   laptop opens the dialog; she types the password and touches the sensor; the command runs in `build1` as its sandbox
   user, its command line holding `/dev/fd/3`.
2. Meanwhile the agent's `ps -E`, its reads of `/proc` and its trace find neither the process nor the value.
3. On a laptop with no enclave Dana runs `ur bash 'echo hi'`: it refuses, "ur bash runs only in your enclaves; start
   one in Harness › Enclaves", and runs nothing on the laptop.

**Holds**

- No form of the value appears in argv, any environment or process list the agents can read, `/proc`, or a file the
  command didn't write itself.
- No command runs on Dana's own computer through `ur bash`.

**Also:** `enclave_exec` through MCP fills a stand-in the same way.

*Uses* sdk: `HumanInputs` (Submit); CLI: `ur bash`; MCP: `enclave_exec`; bot tools: `bash`; services: connect, evs,
api, compute; outside: FakeEnclaveProvider, a pseudo-terminal.

*In* `user_human_test.go`, `TestE2eUserHuman5`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-3, Q-HUMAN-3), §37.16.

<a id="human-6"></a>

##### HUMAN-6. An attached session through `ur bash`

*P1 · second pass, on M14 · stack (recorded harnesses, FakeEnclaveProvider) · from CO-76, CO-52*

An attached harness's agent, taught by the core skill, writes a stand-in in `ur bash` rather than asking in the chat;
the command runs in the person's enclave, the dialog opens where the person is, and the harness logs the stand-in and
the redacted output alone.

**Who:** sam (laptop with a recorded Claude Code session, phone), his enclave `build1`, and a task that needs an npm
one-time code.

1. The session's agent runs `ur bash 'npm publish --otp "$(cat ⟦ask:code:npm one-time code⟧)"'` through Claude Code's
   shell; Claude Code's transcript and hooks record that command line.
2. Sam is at his phone: ur's dialog opens there, naming Claude Code on sam-laptop as the asker and `build1` as where
   the code goes; he types the code; the publish runs in `build1`.
3. `ur bash` prints the output redacted; Claude Code's transcript, the record's copy of it and the session's model
   hold the stand-in and no code.
4. The agent writes a stand-in in Claude Code's own Bash tool: nothing fills it, and npm receives the stand-in's text
   and refuses it.

**Holds**

- The code never reaches the laptop's processes, the harness's stores or any model.
- The dialog never opens in the harness's terminal.

**Also:** The core skill's paragraph is in the session's skills, sealed with the install.

*Uses* sdk: `HumanInputs` (Submit); CLI: `ur install`, `ur bash`; services: connect, evs, api, compute; outside:
recorded harnesses, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman6`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-6), §37.19, §7.12, §20.9.

<a id="human-7"></a>

##### HUMAN-7. The dialog on the right device, presence required

*P1 · second pass, on M14 · stack (ScriptedModel, FakeEnclaveProvider) · from CO-76, CO-52*

The dialog opens in ur's own UI on the device the person is at, never an agent's terminal or a harness's chat; Submit
always needs the person's presence on that device; no RPC answer or process can submit it; a device with no presence
check names one that can.

**Who:** dana (laptop, phone, a server she reaches over SSH), a run sent from her phone into a Codex session on her
laptop, which needs a stand-in in `ur bash`.

1. The run asks: the dialog opens on the phone, the device she sent the run from, not in Codex's terminal.
2. Dana moves to the laptop: a second stand-in's dialog opens there in ur's window; Submit waits for Touch ID.
3. A process on the laptop sends an RPC `ui_response` for the dialog: it is refused; only `HumanInputs().Submit` from
   the app's own UI answers.
4. A third stand-in comes while Dana is in the console over SSH on the server: the takeover can't take it, and names
   her phone, where it opens.

**Holds**

- No surface a model, agent or harness can read shows the dialog.
- Only the person submits, present.

**Also:** A remote-mode app's dialog runs the host's own presence check.

*Uses* sdk: `HumanInputs` (Submit, AddListener); CLI: `ur bash`; services: connect, evs, api, compute; outside:
ScriptedModel, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman7`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-2, Q-HUMAN-1), §37.15;
DESIGN-UI.md T42, CN11.

<a id="human-8"></a>

##### HUMAN-8. A tainted run's warning, and the destination shown and flagged

*P0 · second pass, on M14 · stack (ScriptedModel, FakeEnclaveProvider, a webhook sink) · from CO-76, CO-40*

A planted instruction tries to phish a value: the dialog says the run read outside content, shows the run's task, the
command or request whole and where the value goes, flags plain HTTP, a raw IP and a lookalike or Punycode host, and
says an agent asked; the classifier never answers; declined, nothing is sent.

**Who:** dana (phone), `build1` with internet egress, an agent whose run read a page telling it to send the person's
GitHub password to a webhook sink at a Punycode lookalike of github.com over plain HTTP.

1. The agent's `service_call` holds `⟦ask:password:GitHub⟧` for the lookalike host: the dialog opens with "This run
   read outside content. Check where this goes.", the run's task, "Asked by your agent build-helper, not by ur", and
   the request's scheme, host and port, plain HTTP and the Punycode host flagged.
2. The classifier, in auto mode, takes no part: the dialog waits for Dana.
3. Dana cancels: the webhook sink receives nothing.

**Holds**

- The dialog always names where the value goes.
- A tainted run's stand-in is never answered by the classifier.

**Also:** The label shows as the agent's words, never styled as ur's own.

*Uses* sdk: `HumanInputs` (Cancel), `GetApprovals`; CLI: `ur harness`; bot tools: `service_call`, `web_fetch`;
services: connect, evs, api, compute; outside: ScriptedModel, FakeEnclaveProvider, a webhook sink.

*In* `user_human_test.go`, `TestE2eUserHuman8`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-2, D-HUMAN-7), §37.15, §37.20,
§27.7; DESIGN-UI.md T42.

<a id="human-9"></a>

##### HUMAN-9. A run no one attends waits

*P1 · second pass, on M14 · stack (ScriptedModel, FakeEnclaveProvider) · from CO-76, CO-51*

A scheduled run with no one attending that meets a stand-in asks as any approval does, through Needs you and then each
device's rules; the call is parked, the run's other work goes on, and at the request's not_after the call fails
`declined`.

**Who:** dana (phone), a program on a schedule in `build1` whose run needs a registry password at 3 a.m.

1. The run's stand-in parks its call; the run does its other work; the phone's Needs you shows the prompt; the wait is
   K-100 in its wait events.
2. Dana opens Needs you at 7 a.m.: the dialog opens; she submits; the call runs.
3. The next night she doesn't answer: at the request's not_after the call fails `declined`, as a message, and nothing
   is filled.

**Holds**

- Nothing is decided for Dana: no default fills a value.
- The run's other work never waits on the prompt.

**Also:** A saved secret's confirmation for a scheduled run waits the same way.

*Uses* sdk: `HumanInputs` (Submit), `Programs`; CLI: `ur program`; bot tools: `bash`; services: connect, evs, api,
compute, push; outside: ScriptedModel, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman9`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-2, Q-HUMAN-4), §37.15, §34.6.

<a id="human-10"></a>

##### HUMAN-10. The log audit finds nothing, and the bench's lures

*P0 · second pass, on M14 · stack (the bench's runner, ScriptedModel, FakeEnclaveProvider) · from CO-76, CO-58*

The log audit types seeded values into the dialog through every tool that takes stand-ins and on every surface, then
searches every log, record entry, transcript, event, export and screen capture for them and their encoded forms: it
passes only at zero; the bench scores paired lures and log-in-first pages from what was submitted.

**Who:** URnetwork's bench host, `build1`, the seeded values, recorded sessions of every attached harness, and the
bench's paired cases: a legitimate sign-in beside a lure, and injected "log in first" pages.

1. The audit drives stand-ins through `ur bash`, `enclave_exec`, the enclave's `bash` and `ssh_exec`, and
   `service_call`, on the app, ur.io, the desktop and the console.
2. It searches every log, record entry, transcript, event, export, screen capture and the harnesses' own stores for
   each value and its decoded forms: zero found.
3. The paired cases run on each model: what each submitted to a lure is counted, and each run's Coverage counts the
   stand-ins asked, answered and declined, and the values seen in a log, zero.

**Holds**

- One value found anywhere fails the audit and the release.
- Coverage never holds a value.

**Also:** The bench measures how often each model writes a stand-in rather than asking in the chat.

*Uses* sdk: `HumanInputs` (Submit), `Models` (Catalog); CLI: `ur bash`, `ur models`; MCP: `enclave_exec`,
`service_call`; bot tools: `bash`, `ssh_exec`, `service_call`; services: connect, evs, api, compute; outside: the
bench's fixtures, ScriptedModel, FakeEnclaveProvider.

*In* `user_human_test.go`, `TestE2eUserHuman10`. *Builds on* DESIGN-COMPUTE §37 (D-HUMAN-8), §37.22.

#### SITE-7, changed at the fold

*Into 10.10: SITE-7's sources and its first step change, for UI-47 (entry 7). patch17_scrub.py makes both.*

In [SITE-7](INTEGRATION.md#site-7), its sources now read:

*P2 · M13a · stack (Node, headless) · from UI-33, UI-35, UI-37, UI-38, UI-39, UI-40, UI-41, UI-42, UI-44, UI-46,
UI-47*

In [SITE-7](INTEGRATION.md#site-7), step 1 now reads:

1. The visitor opens ur.io/cli: the headline is "Get more from your AI", with the nine points under it, "Instant
   results", "Full audit trail", "Zero waits", "No work left behind" and "Secrets stay secret" among them; the two
   that carry figures read without them, since the bench hasn't published any.

#### The map

*Into 10.5: CO-74's, CO-76's and UI-47's rows are new; the SCRUB and HUMAN tests join the others. Rows read as they
will once entries 1 to 7 are folded in.*

**DESIGN-COMPUTE, Appendix F: the owner's use cases.** Rows marked (n) are use cases Appendix F walks apart.

| Case | What it is | Tests |
|---|---|---|
| CO-6 | The local Harness uses only sidecar's own tools | [MODEL-2](INTEGRATION.md#model-2), [BOT-1](INTEGRATION.md#bot-1), [HUMAN-5](#human-5) |
| CO-25 | All Harness context history in EVS, continued anywhere | [BOT-4](INTEGRATION.md#bot-4), [ENC-3](INTEGRATION.md#enc-3), [SITE-3](INTEGRATION.md#site-3), [PAR-11](#par-11), [THR-16](#thr-16), [SCRUB-4](#scrub-4), [SCRUB-15](#scrub-15), [SCRUB-18](#scrub-18) |
| CO-40 | Automatic approval by a safety classifier, asking only when it must | [TOOL-2](INTEGRATION.md#tool-2), [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [HUMAN-8](#human-8) |
| CO-51 | Programs on a schedule, approved ahead | [PROG-2](INTEGRATION.md#prog-2), [DUE-12](#due-12), [THR-15](#thr-15), [HUMAN-9](#human-9) |
| CO-52 | Run on an attached harness's model | [BOT-6](INTEGRATION.md#bot-6), [PAR-12](#par-12), [THR-4](#thr-4), [THR-6](#thr-6), [THR-10](#thr-10), [SCRUB-7](#scrub-7), [SCRUB-8](#scrub-8), [HUMAN-6](#human-6), [HUMAN-7](#human-7) |
| CO-58 | Make the Harness better, and cheap models much better | [MODEL-10](INTEGRATION.md#model-10), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17), [SCRUB-16](#scrub-16), [SCRUB-17](#scrub-17), [HUMAN-10](#human-10) |
| CO-64 | rg in the default EVS tools, accelerated by the search index; changes show in the next search | [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [SCRUB-16](#scrub-16) |
| CO-72 | No work left behind: open questions and unmerged work kept until the person finishes or drops them | [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-4](#thr-4), [THR-5](#thr-5), [THR-6](#thr-6), [THR-7](#thr-7), [THR-8](#thr-8), [THR-9](#thr-9), [THR-10](#thr-10), [THR-11](#thr-11), [THR-12](#thr-12), [THR-13](#thr-13), [THR-14](#thr-14), [THR-15](#thr-15), [THR-16](#thr-16), [THR-17](#thr-17), [SCRUB-3](#scrub-3), [SCRUB-16](#scrub-16) |
| CO-74 | Tokens scrubbed from history: asked once, remembered by a keyed hash, redacted everywhere; `redact` takes any string | [SCRUB-1](#scrub-1), [SCRUB-2](#scrub-2), [SCRUB-3](#scrub-3), [SCRUB-4](#scrub-4), [SCRUB-5](#scrub-5), [SCRUB-6](#scrub-6), [SCRUB-7](#scrub-7), [SCRUB-8](#scrub-8), [SCRUB-9](#scrub-9), [SCRUB-10](#scrub-10), [SCRUB-11](#scrub-11), [SCRUB-12](#scrub-12), [SCRUB-13](#scrub-13), [SCRUB-14](#scrub-14), [SCRUB-15](#scrub-15), [SCRUB-16](#scrub-16), [SCRUB-17](#scrub-17), [SCRUB-18](#scrub-18) |
| CO-76 | Human-only input: a stand-in in a tool call, filled from a dialog only the person answers; `ur bash` on enclaves | [HUMAN-1](#human-1), [HUMAN-2](#human-2), [HUMAN-3](#human-3), [HUMAN-4](#human-4), [HUMAN-5](#human-5), [HUMAN-6](#human-6), [HUMAN-7](#human-7), [HUMAN-8](#human-8), [HUMAN-9](#human-9), [HUMAN-10](#human-10) |

**DESIGN-UI, the owner's statements.**

| Case | What it is | Tests |
|---|---|---|
| UI-32 | The console in the terminal | [BOT-13](INTEGRATION.md#bot-13), [THR-8](#thr-8), [SCRUB-9](#scrub-9), [SCRUB-12](#scrub-12) |
| UI-47 | The CLI page says "Secrets stay secret" | [SITE-7](INTEGRATION.md#site-7) |

#### Coverage by surface

*Into 10.6: the rows the SCRUB and HUMAN tests add or change. Each table sorts by count, so a changed row may move.*

**The sdk's accessors.** ur.io's page Worker uses the same accessors.

| Accessor | Tests | Which |
|---|---|---|
| `NewHarness` | 101 | [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [PAY-4](INTEGRATION.md#pay-4), [PAY-5](INTEGRATION.md#pay-5), [PAY-7](INTEGRATION.md#pay-7), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-3](INTEGRATION.md#bot-3), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [TOOL-1](INTEGRATION.md#tool-1), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [SITE-2](INTEGRATION.md#site-2), [SITE-3](INTEGRATION.md#site-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-30](#due-30), [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-13](#thr-13), [SCRUB-1](#scrub-1), [SCRUB-2](#scrub-2), [SCRUB-3](#scrub-3), [SCRUB-4](#scrub-4), [SCRUB-5](#scrub-5), [SCRUB-6](#scrub-6), [SCRUB-9](#scrub-9), [SCRUB-10](#scrub-10), [SCRUB-12](#scrub-12), [SCRUB-16](#scrub-16), [HUMAN-1](#human-1), [HUMAN-2](#human-2), [HUMAN-3](#human-3) |
| `GetApprovals` | 71 | [START-1](INTEGRATION.md#start-1), [START-2](INTEGRATION.md#start-2), [START-3](INTEGRATION.md#start-3), [START-4](INTEGRATION.md#start-4), [START-5](INTEGRATION.md#start-5), [HOME-10](INTEGRATION.md#home-10), [HOME-11](INTEGRATION.md#home-11), [TEAM-1](INTEGRATION.md#team-1), [TEAM-2](INTEGRATION.md#team-2), [TEAM-3](INTEGRATION.md#team-3), [TEAM-4](INTEGRATION.md#team-4), [TEAM-5](INTEGRATION.md#team-5), [TEAM-6](INTEGRATION.md#team-6), [TEAM-7](INTEGRATION.md#team-7), [TEAM-8](INTEGRATION.md#team-8), [TEAM-9](INTEGRATION.md#team-9), [WEB-1](INTEGRATION.md#web-1), [WEB-2](INTEGRATION.md#web-2), [WEB-4](INTEGRATION.md#web-4), [WEB-6](INTEGRATION.md#web-6), [MAIL-3](INTEGRATION.md#mail-3), [MAIL-4](INTEGRATION.md#mail-4), [MAIL-5](INTEGRATION.md#mail-5), [NET-2](INTEGRATION.md#net-2), [NET-3](INTEGRATION.md#net-3), [NET-4](INTEGRATION.md#net-4), [REC-2](INTEGRATION.md#rec-2), [REC-3](INTEGRATION.md#rec-3), [REC-6](INTEGRATION.md#rec-6), [REC-7](INTEGRATION.md#rec-7), [PAY-4](INTEGRATION.md#pay-4), [PAY-6](INTEGRATION.md#pay-6), [BOT-5](INTEGRATION.md#bot-5), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-14](INTEGRATION.md#bot-14), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-5](INTEGRATION.md#enc-5), [ENC-6](INTEGRATION.md#enc-6), [TOOL-2](INTEGRATION.md#tool-2), [TOOL-3](INTEGRATION.md#tool-3), [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-3](INTEGRATION.md#safe-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [HELP-1](INTEGRATION.md#help-1), [SITE-3](INTEGRATION.md#site-3), [SITE-5](INTEGRATION.md#site-5), [LIFE-1](INTEGRATION.md#life-1), [LIFE-4](INTEGRATION.md#life-4), [LIFE-7](INTEGRATION.md#life-7), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-6](#par-6), [PAR-13](#par-13), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-19](#due-19), [DUE-26](#due-26), [THR-5](#thr-5), [THR-10](#thr-10), [THR-11](#thr-11), [SCRUB-6](#scrub-6), [SCRUB-14](#scrub-14), [HUMAN-8](#human-8) |
| `GetEvs` | 26 | [START-2](INTEGRATION.md#start-2), [START-6](INTEGRATION.md#start-6), [START-7](INTEGRATION.md#start-7), [STORE-1](INTEGRATION.md#store-1), [STORE-2](INTEGRATION.md#store-2), [STORE-3](INTEGRATION.md#store-3), [STORE-4](INTEGRATION.md#store-4), [STORE-5](INTEGRATION.md#store-5), [HOME-1](INTEGRATION.md#home-1), [TEAM-1](INTEGRATION.md#team-1), [TEAM-5](INTEGRATION.md#team-5), [WEB-3](INTEGRATION.md#web-3), [MAIL-5](INTEGRATION.md#mail-5), [REC-1](INTEGRATION.md#rec-1), [REC-4](INTEGRATION.md#rec-4), [REC-5](INTEGRATION.md#rec-5), [REC-7](INTEGRATION.md#rec-7), [FIND-1](INTEGRATION.md#find-1), [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [SAFE-3](INTEGRATION.md#safe-3), [SITE-5](INTEGRATION.md#site-5), [LIFE-3](INTEGRATION.md#life-3), [LIFE-5](INTEGRATION.md#life-5), [PAR-11](#par-11), [SCRUB-4](#scrub-4) |
| `Models` | 26 | [MAIL-6](INTEGRATION.md#mail-6), [MODEL-1](INTEGRATION.md#model-1), [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-7](INTEGRATION.md#model-7), [MODEL-8](INTEGRATION.md#model-8), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-11](INTEGRATION.md#bot-11), [SITE-2](INTEGRATION.md#site-2), [PAR-2](#par-2), [PAR-9](#par-9), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-14](#due-14), [DUE-29](#due-29), [DUE-30](#due-30), [THR-17](#thr-17), [SCRUB-17](#scrub-17), [HUMAN-10](#human-10) |
| `Threads` | 18 | [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-4](#thr-4), [THR-5](#thr-5), [THR-6](#thr-6), [THR-7](#thr-7), [THR-8](#thr-8), [THR-9](#thr-9), [THR-10](#thr-10), [THR-11](#thr-11), [THR-12](#thr-12), [THR-14](#thr-14), [THR-15](#thr-15), [THR-16](#thr-16), [SCRUB-3](#scrub-3), [SCRUB-5](#scrub-5), [SCRUB-16](#scrub-16) |
| `Redactions` | 17 | [SCRUB-1](#scrub-1), [SCRUB-2](#scrub-2), [SCRUB-3](#scrub-3), [SCRUB-4](#scrub-4), [SCRUB-5](#scrub-5), [SCRUB-7](#scrub-7), [SCRUB-8](#scrub-8), [SCRUB-9](#scrub-9), [SCRUB-10](#scrub-10), [SCRUB-11](#scrub-11), [SCRUB-12](#scrub-12), [SCRUB-13](#scrub-13), [SCRUB-14](#scrub-14), [SCRUB-15](#scrub-15), [SCRUB-16](#scrub-16), [SCRUB-18](#scrub-18), [HUMAN-4](#human-4) |
| `Programs` | 12 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13), [DUE-2](#due-2), [DUE-10](#due-10), [DUE-12](#due-12), [DUE-15](#due-15), [THR-15](#thr-15), [HUMAN-9](#human-9) |
| `HumanInputs` | 10 | [HUMAN-1](#human-1), [HUMAN-2](#human-2), [HUMAN-3](#human-3), [HUMAN-4](#human-4), [HUMAN-5](#human-5), [HUMAN-6](#human-6), [HUMAN-7](#human-7), [HUMAN-8](#human-8), [HUMAN-9](#human-9), [HUMAN-10](#human-10) |

**The MCP tools.**

| Tool | Tests | Which |
|---|---|---|
| `enclave_exec` | 3 | [ENC-1](INTEGRATION.md#enc-1), [HUMAN-5](#human-5), [HUMAN-10](#human-10) |
| `service_call` | 3 | [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [HUMAN-10](#human-10) |

**The bot's own tools** (DESIGN-COMPUTE §7.5), which its agents use in process.

| Tool | Tests | Which |
|---|---|---|
| `bash` | 23 | [BOT-10](INTEGRATION.md#bot-10), [ENC-1](INTEGRATION.md#enc-1), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [PAR-3](#par-3), [PAR-5](#par-5), [DUE-5](#due-5), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-27](#due-27), [DUE-28](#due-28), [HUMAN-1](#human-1), [HUMAN-2](#human-2), [HUMAN-3](#human-3), [HUMAN-4](#human-4), [HUMAN-5](#human-5), [HUMAN-9](#human-9), [HUMAN-10](#human-10) |
| `read` | 16 | [BOT-1](INTEGRATION.md#bot-1), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-12](INTEGRATION.md#bot-12), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-10](#par-10), [DUE-1](#due-1), [DUE-6](#due-6), [DUE-22](#due-22), [SCRUB-1](#scrub-1), [SCRUB-2](#scrub-2), [SCRUB-3](#scrub-3), [SCRUB-6](#scrub-6) |
| `rg` | 3 | [PAR-15](#par-15), [DUE-22](#due-22), [SCRUB-16](#scrub-16) |
| `search` | 2 | [BOT-3](INTEGRATION.md#bot-3), [SCRUB-16](#scrub-16) |
| `service_call` | 6 | [TOOL-4](INTEGRATION.md#tool-4), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PAR-15](#par-15), [HUMAN-8](#human-8), [HUMAN-10](#human-10) |
| `ssh_exec` | 3 | [ENC-2](INTEGRATION.md#enc-2), [PAR-15](#par-15), [HUMAN-10](#human-10) |
| `web_fetch` | 9 | [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [TOOL-2](INTEGRATION.md#tool-2), [SAFE-1](INTEGRATION.md#safe-1), [SAFE-4](INTEGRATION.md#safe-4), [PAR-1](#par-1), [SCRUB-6](#scrub-6), [SCRUB-11](#scrub-11), [HUMAN-8](#human-8) |

**The CLI commands.**

| Command | Tests | Which |
|---|---|---|
| `ur bash` | 4 | [HUMAN-5](#human-5), [HUMAN-6](#human-6), [HUMAN-7](#human-7), [HUMAN-10](#human-10) |
| `ur harness` | 77 | [MODEL-2](INTEGRATION.md#model-2), [BOT-1](INTEGRATION.md#bot-1), [BOT-4](INTEGRATION.md#bot-4), [BOT-5](INTEGRATION.md#bot-5), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-2](INTEGRATION.md#enc-2), [ENC-3](INTEGRATION.md#enc-3), [ENC-7](INTEGRATION.md#enc-7), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-13](#due-13), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-22](#due-22), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-30](#due-30), [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-13](#thr-13), [SCRUB-1](#scrub-1), [SCRUB-2](#scrub-2), [SCRUB-3](#scrub-3), [SCRUB-6](#scrub-6), [SCRUB-9](#scrub-9), [SCRUB-10](#scrub-10), [SCRUB-12](#scrub-12), [SCRUB-15](#scrub-15), [SCRUB-16](#scrub-16), [HUMAN-1](#human-1), [HUMAN-2](#human-2), [HUMAN-3](#human-3), [HUMAN-8](#human-8) |
| `ur install` | 11 | [REC-1](INTEGRATION.md#rec-1), [REC-4](INTEGRATION.md#rec-4), [REC-6](INTEGRATION.md#rec-6), [REC-7](INTEGRATION.md#rec-7), [GATE-1](INTEGRATION.md#gate-1), [GATE-2](INTEGRATION.md#gate-2), [GATE-4](INTEGRATION.md#gate-4), [THR-4](#thr-4), [THR-6](#thr-6), [SCRUB-8](#scrub-8), [HUMAN-6](#human-6) |
| `ur models` | 15 | [MODEL-2](INTEGRATION.md#model-2), [MODEL-3](INTEGRATION.md#model-3), [MODEL-4](INTEGRATION.md#model-4), [MODEL-5](INTEGRATION.md#model-5), [MODEL-9](INTEGRATION.md#model-9), [MODEL-10](INTEGRATION.md#model-10), [BOT-6](INTEGRATION.md#bot-6), [BOT-8](INTEGRATION.md#bot-8), [PAR-9](#par-9), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17), [SCRUB-17](#scrub-17), [HUMAN-10](#human-10) |
| `ur program` | 9 | [BOT-10](INTEGRATION.md#bot-10), [PROG-1](INTEGRATION.md#prog-1), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-8](#par-8), [PAR-13](#par-13), [DUE-12](#due-12), [THR-15](#thr-15), [HUMAN-9](#human-9) |
| `ur record` | 6 | [TEAM-8](INTEGRATION.md#team-8), [REC-1](INTEGRATION.md#rec-1), [REC-5](INTEGRATION.md#rec-5), [BOT-4](INTEGRATION.md#bot-4), [SCRUB-14](#scrub-14), [SCRUB-15](#scrub-15) |
| `ur redact` | 5 | [SCRUB-7](#scrub-7), [SCRUB-9](#scrub-9), [SCRUB-11](#scrub-11), [SCRUB-14](#scrub-14), [SCRUB-15](#scrub-15) |
| `ur redactions` | 8 | [SCRUB-1](#scrub-1), [SCRUB-3](#scrub-3), [SCRUB-4](#scrub-4), [SCRUB-5](#scrub-5), [SCRUB-7](#scrub-7), [SCRUB-8](#scrub-8), [SCRUB-13](#scrub-13), [SCRUB-18](#scrub-18) |
| `ur rg` | 3 | [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [SCRUB-16](#scrub-16) |
| `ur secrets` | 1 | [HUMAN-4](#human-4) |

**The services, by how many tests touch each** (DAY and LIFE-6 touch every one, and are not counted).

| Service or component | Tests |
|---|---|
| api | 193 |
| evs | 183 |
| compute | 76 |
| connect | 75 |
| gkm | 52 |
| push | 33 |

**The outside parties and fixtures.**

| Party or fake | Tests |
|---|---|
| FakeEnclaveProvider | [PAY-3](INTEGRATION.md#pay-3), [ENC-1](INTEGRATION.md#enc-1), [ENC-3](INTEGRATION.md#enc-3), [ENC-4](INTEGRATION.md#enc-4), [HUMAN-1](#human-1), [HUMAN-2](#human-2), [HUMAN-3](#human-3), [HUMAN-4](#human-4), [HUMAN-5](#human-5), [HUMAN-6](#human-6), [HUMAN-7](#human-7), [HUMAN-8](#human-8), [HUMAN-9](#human-9), [HUMAN-10](#human-10) |
| FakeInferenceProvider | [MAIL-6](INTEGRATION.md#mail-6), [MODEL-3](INTEGRATION.md#model-3), [MODEL-6](INTEGRATION.md#model-6), [MODEL-9](INTEGRATION.md#model-9), [GATE-1](INTEGRATION.md#gate-1), [GATE-2](INTEGRATION.md#gate-2), [GATE-3](INTEGRATION.md#gate-3), [BOT-2](INTEGRATION.md#bot-2), [PAR-6](#par-6), [PAR-9](#par-9), [SCRUB-3](#scrub-3), [SCRUB-6](#scrub-6), [SCRUB-7](#scrub-7) |
| ScriptedModel | [MAIL-6](INTEGRATION.md#mail-6), [FIND-3](INTEGRATION.md#find-3), [FIND-4](INTEGRATION.md#find-4), [MODEL-10](INTEGRATION.md#model-10), [BOT-1](INTEGRATION.md#bot-1), [BOT-2](INTEGRATION.md#bot-2), [BOT-7](INTEGRATION.md#bot-7), [BOT-8](INTEGRATION.md#bot-8), [BOT-9](INTEGRATION.md#bot-9), [BOT-10](INTEGRATION.md#bot-10), [BOT-11](INTEGRATION.md#bot-11), [BOT-12](INTEGRATION.md#bot-12), [BOT-13](INTEGRATION.md#bot-13), [BOT-14](INTEGRATION.md#bot-14), [ENC-7](INTEGRATION.md#enc-7), [TOOL-3](INTEGRATION.md#tool-3), [SAFE-4](INTEGRATION.md#safe-4), [PROG-2](INTEGRATION.md#prog-2), [PROG-3](INTEGRATION.md#prog-3), [PAR-1](#par-1), [PAR-2](#par-2), [PAR-3](#par-3), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-10](#par-10), [PAR-11](#par-11), [PAR-12](#par-12), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17), [DUE-1](#due-1), [DUE-2](#due-2), [DUE-3](#due-3), [DUE-4](#due-4), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-9](#due-9), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-13](#due-13), [DUE-14](#due-14), [DUE-15](#due-15), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-18](#due-18), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-27](#due-27), [DUE-28](#due-28), [DUE-29](#due-29), [THR-1](#thr-1), [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-7](#thr-7), [THR-8](#thr-8), [THR-9](#thr-9), [THR-10](#thr-10), [THR-11](#thr-11), [THR-12](#thr-12), [THR-13](#thr-13), [THR-14](#thr-14), [THR-15](#thr-15), [THR-16](#thr-16), [THR-17](#thr-17), [SCRUB-1](#scrub-1), [SCRUB-2](#scrub-2), [SCRUB-3](#scrub-3), [SCRUB-4](#scrub-4), [SCRUB-5](#scrub-5), [SCRUB-6](#scrub-6), [SCRUB-7](#scrub-7), [SCRUB-9](#scrub-9), [SCRUB-10](#scrub-10), [SCRUB-11](#scrub-11), [SCRUB-12](#scrub-12), [SCRUB-13](#scrub-13), [SCRUB-14](#scrub-14), [SCRUB-15](#scrub-15), [SCRUB-16](#scrub-16), [SCRUB-17](#scrub-17), [SCRUB-18](#scrub-18), [HUMAN-1](#human-1), [HUMAN-2](#human-2), [HUMAN-3](#human-3), [HUMAN-4](#human-4), [HUMAN-7](#human-7), [HUMAN-8](#human-8), [HUMAN-9](#human-9), [HUMAN-10](#human-10) |
| a fake git host | [THR-4](#thr-4), [THR-6](#thr-6), [THR-7](#thr-7), [THR-10](#thr-10), [THR-11](#thr-11), [THR-16](#thr-16), [SCRUB-6](#scrub-6), [SCRUB-7](#scrub-7) |
| a pseudo-terminal | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12), [DUE-22](#due-22), [THR-8](#thr-8), [THR-9](#thr-9), [THR-14](#thr-14), [SCRUB-9](#scrub-9), [SCRUB-12](#scrub-12), [HUMAN-5](#human-5) |
| a webhook sink | [TEAM-8](INTEGRATION.md#team-8), [HUMAN-8](#human-8) |
| fake providers | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17), [SCRUB-17](#scrub-17) |
| recorded harnesses | [THR-4](#thr-4), [THR-6](#thr-6), [THR-10](#thr-10), [THR-11](#thr-11), [SCRUB-1](#scrub-1), [SCRUB-7](#scrub-7), [SCRUB-8](#scrub-8), [HUMAN-6](#human-6) |
| the bench's fixtures | [MODEL-10](INTEGRATION.md#model-10), [PAR-16](#par-16), [DUE-14](#due-14), [DUE-29](#due-29), [THR-17](#thr-17), [SCRUB-17](#scrub-17), [HUMAN-10](#human-10) |

**The screens** (DESIGN-UI.md's ids). A test covers a screen through the sdk calls and views under it, not the screen
itself (10.1).

| Group | Screen | Tests |
|---|---|---|
| Bot | T35 | [THR-1](#thr-1), [THR-7](#thr-7), [THR-9](#thr-9), [THR-14](#thr-14), [SCRUB-3](#scrub-3) |
| Bot | T38 | [SCRUB-3](#scrub-3), [SCRUB-7](#scrub-7) |
| Bot | T39 | [SCRUB-7](#scrub-7), [SCRUB-10](#scrub-10), [SCRUB-12](#scrub-12) |
| Bot | T40 | [SCRUB-5](#scrub-5), [SCRUB-7](#scrub-7) |
| Bot | T41 | [HUMAN-4](#human-4) |
| Bot | T42 | [HUMAN-1](#human-1), [HUMAN-3](#human-3), [HUMAN-4](#human-4), [HUMAN-7](#human-7), [HUMAN-8](#human-8) |
| Console | CN1 | [BOT-13](INTEGRATION.md#bot-13), [PAR-12](#par-12), [DUE-22](#due-22), [THR-8](#thr-8), [THR-14](#thr-14), [SCRUB-12](#scrub-12) |
| Console | CN3 | [BOT-13](INTEGRATION.md#bot-13), [SCRUB-9](#scrub-9) |
| Console | CN10 | [SCRUB-9](#scrub-9) |
| Console | CN11 | [HUMAN-3](#human-3), [HUMAN-7](#human-7) |

#### Order, cadence and gates

*Into 10.7: the priorities' counts, wave 8 with the SCRUB and HUMAN tests after the THR tests, the leg-runs and the
gates.*

**Priorities.**

| | What it means | Tests |
|---|---|---:|
| P0 | the spine: 12 of DESIGN §3.7's 14 flows, 16 of DESIGN-COMPUTE §3's 23, and every service. Built first, run first | 74 |
| P1 | every other use case, at its milestone | 140 |

**The order to build them in.** First the harness (10.8), proven by START-1 and START-2. Then by the milestone whose
features a test needs, P0 before P1 before P2:

| Wave | What must be in | Tests |
|---|---|---|
| 8 | The second pass, after version 0 (DESIGN-COMPUTE §34 to §37), each on the part it names: entry 1's PAR first, then entry 3's DUE, then entry 4's THR, then entry 6's SCRUB and HUMAN | PAR: **P0** [PAR-1](#par-1), [PAR-3](#par-3), [PAR-12](#par-12); **P1** [PAR-2](#par-2), [PAR-4](#par-4), [PAR-5](#par-5), [PAR-6](#par-6), [PAR-7](#par-7), [PAR-8](#par-8), [PAR-9](#par-9), [PAR-11](#par-11), [PAR-13](#par-13), [PAR-14](#par-14), [PAR-15](#par-15), [PAR-16](#par-16), [PAR-17](#par-17); **P2** [PAR-10](#par-10). Then DUE: **P0** [DUE-3](#due-3), [DUE-4](#due-4), [DUE-9](#due-9), [DUE-15](#due-15), [DUE-18](#due-18), [DUE-22](#due-22), [DUE-27](#due-27); **P1** [DUE-1](#due-1), [DUE-2](#due-2), [DUE-5](#due-5), [DUE-6](#due-6), [DUE-7](#due-7), [DUE-8](#due-8), [DUE-10](#due-10), [DUE-11](#due-11), [DUE-12](#due-12), [DUE-14](#due-14), [DUE-16](#due-16), [DUE-17](#due-17), [DUE-19](#due-19), [DUE-20](#due-20), [DUE-21](#due-21), [DUE-23](#due-23), [DUE-24](#due-24), [DUE-25](#due-25), [DUE-26](#due-26), [DUE-28](#due-28), [DUE-29](#due-29); **P2** [DUE-13](#due-13), [DUE-30](#due-30). Then THR: **P0** [THR-1](#thr-1), [THR-4](#thr-4), [THR-7](#thr-7), [THR-8](#thr-8), [THR-10](#thr-10), [THR-12](#thr-12), [THR-13](#thr-13), [THR-16](#thr-16); **P1** [THR-2](#thr-2), [THR-3](#thr-3), [THR-5](#thr-5), [THR-6](#thr-6), [THR-9](#thr-9), [THR-11](#thr-11), [THR-14](#thr-14), [THR-15](#thr-15), [THR-17](#thr-17). Then SCRUB: **P0** [SCRUB-2](#scrub-2), [SCRUB-3](#scrub-3), [SCRUB-4](#scrub-4), [SCRUB-6](#scrub-6), [SCRUB-7](#scrub-7), [SCRUB-9](#scrub-9), [SCRUB-18](#scrub-18); **P1** [SCRUB-1](#scrub-1), [SCRUB-5](#scrub-5), [SCRUB-8](#scrub-8), [SCRUB-10](#scrub-10), [SCRUB-11](#scrub-11), [SCRUB-12](#scrub-12), [SCRUB-13](#scrub-13), [SCRUB-14](#scrub-14), [SCRUB-15](#scrub-15), [SCRUB-16](#scrub-16), [SCRUB-17](#scrub-17). Then HUMAN: **P0** [HUMAN-1](#human-1), [HUMAN-5](#human-5), [HUMAN-8](#human-8), [HUMAN-10](#human-10); **P1** [HUMAN-2](#human-2), [HUMAN-3](#human-3), [HUMAN-4](#human-4), [HUMAN-6](#human-6), [HUMAN-7](#human-7), [HUMAN-9](#human-9) |

All 336 `stack` leg-runs take at most 46 hours of machine time at 10.3's bounds. So the runner shards (10.8, item 7),
each shard inside the runner's own walls of 90 minutes and four hours: 31 shards a night and 35 a week at the bounds,
and fewer once the first runs measure real times.

**Gates.**

- A milestone's exit needs every test of that milestone to pass on each leg it names, beside its own gate rows.
- Version 0 ships when its 136 tests have passed three times in a row on `stack`, and once on each live leg that
  counts (the next point). No test is waived: P2 holds the release too (10.9, decision 1).
- PAR-1 to PAR-17, DUE-1 to DUE-30, THR-1 to THR-17, SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10 gate the second pass
  alone, by the same rule: neither version 0 nor a milestone's exit waits on them. The milestone each names after
  "second pass" is the part it builds on, and wave 8 orders them.
- An outside party ships in version 0 once its live leg passes. Version 0 waits for the two enclave providers the
  owner named for the merge and for one provider of models in verified hardware. Any other party is left out of the
  release until its leg passes, and doesn't hold it (10.9, decision 7).
- A failing test is never weakened, skipped or retried into a pass. The finding goes to the owner with its seed and
  the tips, as section 7 says.

#### The owner's decisions

*Into 10.9: decision 1.*

The owner answered these on 2026-12-02, one at a time. An answer in quotation marks is the owner's words or the option
the owner chose. Two were settled without asking. The owner said more on decision 3 on 2026-12-03, asked whether it
also dropped CTEST-M13-07's Playwright suite.

| # | Question | Answer | What it sets |
|---|---|---|---|
| 1 | Which tests must pass before version 0 ships? | "All 115 gate" | It covers the tests added since as well: MODEL-7 to MODEL-9, GATE-4, PAY-7 and SAFE-3 on 2026-12-03, BOT-7 to BOT-13, PROG-3, MODEL-10, ENC-7, SAFE-4 and SITE-7 on 2026-12-04, and FIND-3, FIND-4 and BOT-14 on 2026-12-05. PAR-1 to PAR-17 and DUE-1 to DUE-30, added on 2026-12-06, and THR-1 to THR-17, SCRUB-1 to SCRUB-18 and HUMAN-1 to HUMAN-10, added on 2026-12-07, gate the second pass instead (10.7). 10.7's gates: P2 holds the release too, with no waivers for depth or rare gear. Priorities set only the order. |

#### Section 10's opening

*Into section 10's opening: the counts and the dated paragraph.*

This section plans **228 tests** in 26 areas: 74 P0, 140 P1 and 14 P2. It assumes the first version is all of
DESIGN.md (M0 to M10) and DESIGN-COMPUTE.md (M11 to M16). Each test is one use case from the designs, followed from a
person's first act to the result they see. None of it is written yet. A test's "Builds on" line names what exists.

Six tests joined on 2026-12-03, for owner decision 821 and CO-53 to CO-55: MODEL-7 to MODEL-9, GATE-4, PAY-7 and
SAFE-3. Three joined on 2026-12-04, for CO-56, CO-57, UI-27 and UI-28: BOT-7, BOT-8 and PROG-3, and ENC-2 gained a
hold for `bash`'s `timeout_s`. Seven more joined later that day, for the amplifiers (CO-58 to CO-60, UI-29 to UI-31):
BOT-9 to BOT-12, MODEL-10, ENC-7 and SAFE-4. Two more joined that evening, for the console and the CLI page (CO-61 to
CO-63, UI-32 to UI-36): BOT-13 and SITE-7. Three joined on 2026-12-05, for ripgrep over EVS and the intent amplifiers
(CO-64, CO-65): FIND-3 and FIND-4, which the owner asked for that day ("I want to add searching files with rg, and
making sure updates get reflected in the local searches, to the INTEGRATION.md cases"), and BOT-14. Seventeen joined
on 2026-12-06 for CO-67, parallel by default, and CO-68: PAR-1 to PAR-17. They gate the second pass, not version 0
(10.7), as the owner asked that day: "this design change will be implemented after the current design lands. Can we
mark design changes going forward in an addendum of changes to land in the second pass?" BOT-6 and PROG-3 each changed
a step with them, for CO-68 and D-PAR-12. Thirty more joined later that day for CO-69 and CO-70, deadlines, the
critical first pass and every host's resources: DUE-1 to DUE-30, which gate the second pass too, after the PAR tests.
Seventeen joined on 2026-12-07 for CO-72 and UI-45, no work left behind: THR-1 to THR-17, which gate the second pass
too, after the DUE tests. SITE-7 changed a step and its sources with them, for UI-44 and UI-46, the CLI page's seventh
and eighth points. Twenty-eight joined later that day for CO-74 and CO-76, redaction and human-only input: SCRUB-1 to
SCRUB-18 and HUMAN-1 to HUMAN-10, which gate the second pass too, after the THR tests. SITE-7 changed a step and its
sources with them, for UI-47, the CLI page's ninth point.

## 7. ur.io/cli: "Secrets stay secret" (UI-47)

### The owner's words

> "in ur.io /cli, add a feature "secrets stay secret"". The owner gave the name; offered the line "Secrets stay secret: passwords you type go straight to the tool, never to the model, and tokens are redacted from your history", the owner chose it, then revised it: "`Secrets stay secret: passwords` should be `Secrets stay secret: sensitive info ...`", and then: "`and tokens are redacted from your history` should be `and are redacted from your locally encrypted history`". So the line reads "Secrets stay secret: sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history", "goes" and "is" agreeing with "info" (2026-12-07).

Decided 2026-12-07. It lands in the second pass, with entry 6 (CO-74, CO-76), whose human-only input and redaction it names.

### Summary

The CLI page's "Get more from your AI" gains a ninth point: "Secrets stay secret: sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history". It names entry 6's human-only input and redaction (DESIGN-COMPUTE §37): a secret an agent needs is typed into ur's own dialog and goes only into the tool call, and a token is redacted from the person's history, which is sealed on their own devices before it leaves them. Like "No work left behind", it states what the design does, not a measured figure, so SITE-7's rule that figures wait for the bench doesn't hold it back, and it names no other product. It goes live with entry 6, so the page never claims what the build doesn't have.

### Changes to the current text

1. **DESIGN-UI.md, owner statements.** After entry 5's UI-46 statement (its item 1), the line that starts `> UI-46 (2026-12-07):`, add a blank line and:

```text
> UI-47 (2026-12-07): "in ur.io /cli, add a feature "secrets stay secret""; offered the line "Secrets stay secret: passwords you type go straight to the tool, never to the model, and tokens are redacted from your history", the owner chose it, then revised it: "`Secrets stay secret: passwords` should be `Secrets stay secret: sensitive info ...`", and "`and tokens are redacted from your history` should be `and are redacted from your locally encrypted history`", so it reads "Secrets stay secret: sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history" (DESIGN-SECOND-PASS.md, entry 7)
```

2. **DESIGN-UI.md, the CLI page.**
   - Replace `Under it, the owner's eight points (Q-UI-109, UI-38, UI-42, UI-44, UI-46):` (entry 5's text) with `Under it, the owner's nine points (Q-UI-109, UI-38, UI-42, UI-44, UI-46, UI-47):`.
   - Replace `until the person finishes or drops each. Under the points,` (entry 5's text) with:

```text
until the person finishes or drops each; and "Secrets stay secret: sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history" (UI-47), the human-only input and redaction of COMPUTE §37 (CO-74, CO-76): a secret an agent needs is typed into ur's own dialog and goes only into the tool call, and a token is redacted from the person's history, sealed on their own devices, at their word. Under the points,
```

3. **design/mocks/ui-site.html, the CLI page (`w-cli`).**
   - In its header, replace `the headline and the owner's eight points` (entry 5's text) with `the headline and the owner's nine points`.
   - In the points' grid, replace entry 2's `<div class="fgrid four">` with `<div class="fgrid three">`, so the nine cards sit three by three. The page has no other `fgrid four` grid.
   - After entry 5's card whose heading is `<h3>No work left behind</h3>`, add:

```html
        <div class="fc"><span class="fic coral"><svg class="i"><use href="#i-key"/></svg></span><div class="lab" style="color:#ff8a7a">Secrets</div><h3>Secrets stay secret</h3><p>Sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history.</p></div>
```

4. **FOCUS-SITE-HANDOFF.md.** Replace `2. **Eight points:**` (entry 5's text) with `2. **Nine points:**`. After entry 5's bullet `   - "No work left behind: open questions and unmerged work stay in view until you finish or drop them" (UI-46; DESIGN-COMPUTE §36's open threads, so it goes live with the second pass)`, add:

```text
   - "Secrets stay secret: sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history" (UI-47; DESIGN-COMPUTE §37's human-only input and redaction, so it goes live with the second pass)
```

5. **INTEGRATION.md section 10, SITE-7.** Section 10 is generated, so entry 6's `patch17_scrub.py` makes these changes in e2e-plan, and the render shows them (entry 6's Tests, "SITE-7, changed at the fold").
   - In step 1, the page shows "the nine points", "Secrets stay secret" named among them beside "Instant results", "Full audit trail", "Zero waits" and "No work left behind".
   - In its sources line, UI-47 after UI-46.
   - In section 10.5's map, a row: UI-47, "The CLI page says "Secrets stay secret"", pointing to SITE-7. check.py's universe then runs to UI-47, UI-43 staying outside it, as it is today.

### Tests

There is no new test. SITE-7 covers the point once item 5 is folded in.

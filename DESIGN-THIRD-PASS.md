# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. It follows that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass".

**Entries 1 and 2 are folded, and their text here no longer governs the build.** The owner asked on 2026-12-23: "Please update the design documents with all ammendemnts and changes". The design is DESIGN-COMPUTE.md §52 and §53, as it was built. What stays here is the evidence behind it: what was measured, what the reviews found, and the sources.

**Entry 3 is new and not folded.** None of it governs the current build, with one exception: its opening check, with 54.2's detector, runs before launch (CO-186). The rest waits for the third pass, and §54 is reserved for it in DESIGN-COMPUTE.md. Of its questions, only Q-SKO-1 is decided. The opening check is built on the recommended answers to Q-SKO-5 and Q-SKO-6, as [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) says, and both stay open. Q-SKO-4 waits with the eval suite's part. Q-SKO-2 and Q-SKO-3 are the owner's to answer, and the standing answer (CO-188) doesn't cover them, since the same note says not to start those parts on the recommendation alone.

**Where a number went.** §52.1 to §52.9 and §53.1 to §53.11 kept their numbers in DESIGN-COMPUTE.md, so a code comment that names this file and a section, such as "DESIGN-THIRD-PASS §53.4", means DESIGN-COMPUTE.md's section of that number. Two numbers moved: the orders of work (once 52.10 and 53.12) are done or are in the lists of what waits, and the wait first numbered K-141 is K-143, since DESIGN-MCP.md on the main branch had already taken K-141 and K-142. Two owner statements moved as well, since entry 3's were published first: CO-187 (long sessions) was CO-184, and CO-188 (the standing answer) was CO-185, so a commit from before 2026-12-23's merge may name them by the old number.

## Entries

| # | Entry | Owner statements | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181 | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; DESIGN-DETAILS.md 8.2.11; the `sidecar-git` skill | folded |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183 | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §7.9, §12.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15, §42.11 and Appendix K; DESIGN.md §5.9 | folded |
| 3 | [Skills: opened, and helping](#3-skills-opened-and-helping-co-184) | CO-184, CO-185, CO-186 | 2026-12-23 | DESIGN-COMPUTE.md: a new §54, and edits to §18, §18.1, §20.9, §31.4, §31.10, §31.14.1 and §41.19; DESIGN.md §16.7; DESIGN-UI.md T51 and T53; INTEGRATION.md's TMPL-15 and HIMP-7. For the implementer: [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) | not folded; the opening check runs before launch (CO-186) |

**The rest of the fold of entries 1 and 2.** The changes for long sessions (CO-187, 2026-12-22) had no entry here. The same fold wrote them into DESIGN-COMPUTE.md §7.6, §7.7, §24.5 and §24.6, with [the LONG tests](INTEGRATION.md#long-1).

**What the fold left open:**

- *Not built, or not in the code yet.* DESIGN-COMPUTE.md's 52.10 and 53.12 list each part. The largest are `ur jj` with its bench, the executed drop's applier, and the log under the record and the session journal.
- *Two edits not made.* Entry 2's "one fetch of a ref at a time on a device, its result shared", for §13.4, was not built, so §13.4 does not say it. Its text for DESIGN.md §16.7, when a hook answers, goes in with the code that does it.
- *A test in part, and one with no entry in INTEGRATION.md.* MANY-1 (200 agents, one log) holds for the log alone. Its test of 200 agents recording tool calls comes with the record's code. MANY-13 (200 agents on one desktop for 10 minutes, no call failing for a device limit, shared waits under 100 ms at p95, text still streaming; on a machine of its own) has no test.
- *The owner's decision list.* CO-180 to CO-183, CO-187 and CO-188 are not yet entered as numbered owner decisions in design/source/owner/DECISIONS.md. The next records fold does that, as it did for CO-133 to CO-140.
- *The recommended answers.* The owner accepted them together on 2026-12-23 (CO-188). They were not answered one by one, so DESIGN-COMPUTE.md marks each "taken under CO-188".
- *One change of the design at the fold.* This file had an executed drop erase from the shared git store. A drop is made only on file-mode refs, which the store does not hold, so §52.2 and JJ-4 say that the store is left alone. A redaction leaves git history alone too (§37.10).

## 1. jj beside git, and one packed store per repo (CO-180)

Folded on 2026-12-23 in commit ca036cb1a. See DESIGN-COMPUTE.md §52 and [the JJ tests](INTEGRATION.md#jj-1) in INTEGRATION.md §10.10. <a id="jj-1"></a><a id="jj-2"></a><a id="jj-3"></a><a id="jj-4"></a><a id="jj-5"></a><a id="jj-6"></a><a id="jj-7"></a><a id="jj-8"></a><a id="jj-9"></a><a id="jj-10"></a><a id="jj-11"></a><a id="jj-12"></a>

### Measured before it was built (2026-12-22)

DESIGN-COMPUTE.md 52.11 holds the sizes of each kind of clone, what each agent adds, jj's snapshots, and what jj brings and lacks. These stayed here:

- The sparse estimate adds the loose trees and commits to one 4 KiB block for each deferred blob, since the promisor table then kept one small file per blob. For this repo that table alone was 164 MB.
- The clonefile copy moved the disk's used space by 7 MB, with other work running on the machine, so the true cost is at most about that.

**Our own code can pack this well.** For devices with no system git, a test program packed ripgrep's 14,534 objects with evs_git_delta.go's encoder and git's default rule. Stock git's `index-pack --strict` and `fsck` passed the result.

| Packer | Pack size | Time |
|---|---|---|
| Stock git, 10 tries per object | 3.7 MB | not timed |
| Our encoder, 10 tries | 4.0 MB | 5.2 s |
| Our encoder, 4 tries | 4.3 MB | 2.4 s |

It held every object in memory, which a phone can't, and was not run on this repo's larger history. The build makes 4 tries on every device and packs within a budget of memory (DESIGN-COMPUTE.md 52.2; its own sizes are in 52.11).

**Over `ur://`.** A stand-in `git-remote-ur`, answering `connect` as ours does, served a local bare repository whose hook enforced [owner decision 81](DESIGN.md#od-81)'s committer rule. The real daemon, its proc-receive hook and EVS were not in the test.

| Step | Result |
|---|---|
| `jj git clone ur://acme/app`, fetch, push | works |
| Push with the person's own email | refused, and jj prints the hook's reason |
| Push after `jj config set --repo user.email <client_id>@ur.invalid` | works; the author can still be another person (`jj metaedit --author`) |
| Push after an amend | works, as a forced update |
| Push to `ur/<sidecar_id>/<change>` with `templates.git_push_bookmark` | works |
| Push of a commit with an unresolved conflict | jj refuses it itself |
| jj's extra commit headers through our strict codec (evs_git_object.go) | decode and re-encode to the same bytes, `change-id` and `jj:trees` both |

### Sources

- **jj's source and docs** at main f53c3858 (2026-12-22), Apache-2.0: `core/src/backend.rs` (the `Backend` trait), `git-backend/src/git_backend.rs`, `lib/src/git_subprocess.rs`, `docs/git-compatibility.md`, `docs/roadmap.md`, `docs/technical/concurrency.md`. https://github.com/jj-vcs/jj
- **Agents on jj.** One web search found opinion pieces and guides, and no head-to-head measurement. One guide argues that git is not automatically the bottleneck, and proposes a measured pilot: https://wavect.io/blog/git-worktrees-vs-jujutsu-ai-coding-agents/ (read as a search excerpt only).
- No papers were used, so nothing is filed in factury.

## 2. The bundled tools under many agents (CO-182)

Folded on 2026-12-23 in commit ca036cb1a. See DESIGN-COMPUTE.md §53 and [the MANY tests](INTEGRATION.md#many-2) in INTEGRATION.md §10.10. <a id="many-1"></a><a id="many-2"></a><a id="many-3"></a><a id="many-4"></a><a id="many-5"></a><a id="many-6"></a><a id="many-7"></a><a id="many-8"></a><a id="many-9"></a><a id="many-10"></a><a id="many-11"></a><a id="many-12"></a><a id="many-13"></a><a id="many-14"></a>

### Timed before it was built (2026-12-22)

On the shared Apple silicon Mac, at a load average near 20, with small programs that repeat the code's file operations. The sidecar itself was not run.

**Durable writes for one tool call**, every agent calling without pause:

| Agents | Today: three files, each synced with its directory, one at a time | Shared log, three syncs in turn | Shared log, one sync |
|---|---|---|---|
| 1 | 32 ms | 20 ms | 5 ms |
| 10 | 335 ms | 39 ms | 11 ms |
| 30 | 1,033 ms | 35 ms | 12 ms |
| 200 | **7,866 ms** | 60 ms | **22 ms** |
| Calls a second in all, 30 agents | 28 | 744 | 2,222 |
| Calls a second in all, 200 agents | **25** | 3,154 | **7,684** |

Times are medians. The 200-agent rows were run later the same day, at a load average near 55. "Three files" is the review's reading of one Harness call: its session entry, its node state and its `tool_call` entry. Real agents pause for the model between calls, so they reach this limit later than the test did.

**Counting a workspace's bytes**, which every file write and every `git` call does:

| Workspace | One count | Ten at once |
|---|---|---|
| This repo checked out, 11,731 files | 70 ms | 344 ms |
| 73,984 loose objects, this history's size today | 616 ms | 1,431 ms |

### What was found

"Now" in these tables is the code before the third pass. DESIGN-COMPUTE.md §53 says what became of each.

Four reviews read the code at d0761af59 (2026-12-16): git and the workspace, search, the network tools, and the daemon with the enclaves. The line numbers are that commit's. The checked rows were then looked at again on `sidecar` at 880218b2e (2026-12-21): A5 and C4 are mostly fixed there, C1 has grown, and the rest stand. "Checked" means the code was read a second time for this entry. "Reported" means one reviewer read it and it was not checked again.

**A. Shared by every agent on the device**

| # | Now | Where | With many agents | Basis |
|---|---|---|---|---|
| A1 | Record entries, session nodes and their state are separate files, each synced with its directory, under per-network locks | record_capture.go:345, session_journal.go:383, record_chain.go:451, state_backend.go:114 | every tool call waits for every other agent's | Checked; three files a call reported |
| A2 | One Harness-wide lock is held while an event is recorded, and the recorder writes entries under its own | harness.go:616, harness_record.go:848, :914 | one agent's disk write stops all agents' streaming | Checked |
| A3 | An EVS read takes the pin store's one write lock, and raising a read record writes that repo's whole set, up to 16,384 | evs_pin_store.go:796, :1118, :1310; evs_search_observation.go:21 | all agents' EVS reads queue | Checked; the count per read reported |
| A4 | The budget ledger copies and saves its whole file for each hold and settle, under one lock | budget_ledger.go:358 | priced calls queue | Checked |
| A5 | An agent holds one of 8 work slots for its whole prompt. Only `agent_wait` gives it up | harness_launch.go:117, harness_turn.go:77 | eight agents waiting for approvals stop the rest | Checked. **Mostly fixed on `sidecar`:** calls that need a person park (§34.6), waits for agents and jobs give the slot up, and the 8 is now the backstop |
| A6 | Tainting a run from a command reads every run file to find the caller's | record_run_ancestor.go:20 | calls times runs, and both grow | Checked |
| A7 | A hook's answer waits for its entry to be recorded, within 300 ms | mcp/ingest.go:532 | queueing alone passes the limit. Where the record is required, a late answer blocks the tool | Reported |
| A8 | A closed run's nodes stay in memory until the daemon restarts: `forget` has no caller | harness_record.go:654 | memory grows with every run | Checked |
| A9 | Each model call renders its context under a journal-wide lock, live and recorded | harness_record.go:449 | long contexts queue | Checked in part |

**B. The same work done again**

| # | Now | Where | With many agents | Basis |
|---|---|---|---|---|
| B1 | `ur git` clones and fetches replay the ref's history for each worktree | git_fetch.go:222 | ten agents verify one history ten times | Checked |
| B2 | An online EVS read always downloads, verifies and decrypts. Nothing joins two identical reads, and only the offline path fills the cache | evs_read.go:1007, evs_read_offline.go:305 | N transfers for one file | Checked |
| B3 | `evs_read` fetches its push's record again each time | evs_read_provenance.go:38 | 20 files from one push, 10 agents: 200 fetches | Checked |
| B4 | `evs_list` fills a listing cache it doesn't read, and reads every child's settings | evs_list.go:126, harness_tool_evs.go:554 | a large directory costs many requests per call | Checked; the number of requests reported |
| B5 | A search opens each index shard's tables again. The code that reuses them isn't used there | search_phase.go:176, evs_index_shard_reader.go:834 | searches times shards | Checked in part |
| B6 | A 401 drops the held token and refreshes, even where another call has just replaced it | oauth_client.go:300 | N refreshes in turn. The connection may be marked rejected, so the person must connect again | Checked; the rejection is likely, not shown |
| B7 | A site whose robots.txt fails is asked again by each waiting fetch in turn | fetch_robots.go:80 | one bad site can hold many windows | Checked |
| B8 | Identical fetches and calendar reads in flight aren't joined. The page cache holds 64 pages for all runs | fetch_tool.go:585, fetch_settings.go:209, calendar_ics.go:61 | agents push out each other's pages | Checked for fetch; calendar reported |
| B9 | `mail_read` reads and parses a message twice, whole in memory | harness_mail_read.go:164 | memory has no device limit | Checked |

**C. Costs that grow with the workspace or the history**

| # | Now | Where | With many agents | Basis |
|---|---|---|---|---|
| C1 | Every `write` and `edit`, and every `git` call, counts the whole workspace | harness_workspace.go:224, git_workspace.go:30 | the second table above | Checked. **Grown on `sidecar`:** each `git` call now also walks the worktree again for the names index (harness_workspace_scan.go:17) |
| C2 | `status` with an upstream, `push` and `merge` read every commit both sides reach | git_status.go:239, git_push.go:397, git_merge_base.go:11 | 10,948 files here for one `status` | Checked |
| C3 | A checkout hashes every unchanged file again, one at a time: it passes no index time, so each one counts as possibly changed | git_worktree.go:440, :802 | 232 MB read per agent for each branch switch here | Checked |
| C4 | `grep` and `find` walk everything, `node_modules` included, on one thread each and with no device limit | harness_tool_grep.go:113, harness_tools_run.go:340 | N worktrees, N full scans | Checked. **Partly fixed on `sidecar`:** `rg` and a `grep` built on it are registered where a network is enrolled. `find` and the device limit remain |

**D. Limits**

| # | Now | Where | With many agents | Basis |
|---|---|---|---|---|
| D1 | A window past the 16 is refused, never queued | fetch_egress.go:292 | the 17th call at once fails | Checked |
| D2 | A fetch takes the run's and the agent's allowance before the device's limit refuses it. A search loses its pace slot the same way | fetch_tool.go:590, fetch_get.go:364, websearch_client.go:351 | bursts use up 60 fetches a run without fetching | Checked |
| D3 | Each fetch, search and connected-service call opens its own window and closes it | fetch_get.go:376, oauth_service_call.go:510 | setup is paid on every call | Checked for fetch and search; services reported |
| D4 | Search has 4 device-wide slots, and some calls hold one while they wait for the network | search_engine.go:181 | four slow calls stop local searches | Reported |
| D5 | The agents' container limits memory and tasks for all agents together, not for each command. It takes 64 sessions, and each MCP relay keeps one | enclave_container.go:274 | one build can starve the others, and 50 relays leave 14 sessions | 64 checked; the rest reported. No enclave runs this yet |

**Already shared, and left alone:** the search index and its sync, repo keys, pins, robots.txt once read, service tokens until they expire, record pushes (batched), the MCP server's tool table, and event streams (at most 30 a second per agent).

### Sources of the reviews

- The code at d0761af59 and the timing programs described above, deleted after they ran.
- No papers were used, so nothing is filed in factury.

## 3. Skills: opened, and helping (CO-184)

### The owner's words

> CO-184: "Read in this research paper for oru harness and evaluate whether any technique here would help our goal of getting more from ai: `https://arxiv.org/html/2612.27552v1`" (2026-12-23)

> CO-185: "go ahead and then commit to the sidecar branch, and write a handoff for the implementer" (2026-12-23), answering "Do you want me to write this up as entry 3 in DESIGN-THIRD-PASS.md and add the paper with notes to factury's research papers…?"

> CO-186: "agree" (2026-12-23), answering "should step 1, the opening check on our own skills, run before launch? I recommend yes."

**Status.** Drafted 2026-12-23. No code is changed. CO-186 decides Q-SKO-1: part B, with 54.2's detector, is built and run before launch. The rest waits for the third pass. The other five questions are open, each with a recommended answer. The implementer's note is [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md).

### Summary

**A skill can fail in two ways, and we measure them as one.** The model may never open it, or may open it and get no help. The first is fixed in the description, the second in the text. The bench, the eval suite (§41.19) and the tests of our own skills don't tell them apart.

| Part | What | Recommended |
|---|---|---|
| A | **Count openings** wherever a skill is measured, and never judge the text of a skill nobody opened | Yes, first |
| B | **An opening check on the skills we ship**, asked for in a person's words | **Decided:** before launch (Q-SKO-1, CO-186) |
| C | **Drafts that learn from failed runs**, with their commands run before they are measured | Yes (Q-SKO-2) |
| D | **A first skill for a library**, "Teach your agents this library", where none exists | Yes, after A and C (Q-SKO-3) |

### What the paper found

acumen (arXiv 2612.27552v1) writes and tunes skills for one Python package, and tests them on seven Claude and GPT models. Page numbers are the PDF's.

| Skill | Tasks solved | Skill opened | Page |
|---|---|---|---|
| None | 54% | — | 7, 9 |
| Written once from the source, by Claude Fable 5.1 | 59%, not significant | 45% | 7 to 8 |
| Tuned on failed runs, by Claude Fable 5.1 | **93%** | **85%** | 9 |
| Tuned on failed runs, by GPT-6 Astra | 62% | 56% | 9 |

- **Small models gained most.** Claude Haiku 4.5 went from 15% to 81%, and from $0.14 to $0.08 a run. The five larger models solved 53% to 74% with no skill (p. 9). This is why it bears on getting more from AI.
- **Some models hardly open skills.** Claude Sonnet 5.5 and Haiku 4.5 opened the untuned ones in 4% to 14% of runs (p. 8).
- **The first round did most of the work:** 62% of the total gain (p. 10).
- **The better author tested more.** It ran the package's code 8.3 times while writing its first version, against 2.7 (p. 11). The paper calls this a plausible cause, not a proven one.
- **Long-term notes added nothing:** 91% with them, 93% without (p. 13).

**How far to trust it.** One package, eight kinds of task, three tuning runs per setup. The final tests are new instances of the practice workflows, not new workflows (p. 16). It tested no open-weight model, and no model outside the tuning panel. Our earlier reading points the same way on one-shot skills (SkillsBench, §31.16), and warns that a skill's effect can flip between Codex and Claude Code (SWE-Skills-Bench, behind the second pass's entry 15). So we take the method, and trust only our own numbers.

### What we have today

- **The eval suite** compares a rule or skill with none and reports helps, hurts, costs more for nothing, or no detectable difference. It doesn't record openings. A skill that adds 20 points when opened, but is opened in 45% of runs, shows as 9 points, which is the smallest effect TMPL-15's example can detect.
- **Its worker isn't built.** `templateEvalWorker` is handed each arm as text, and only a test implements it. A skill pasted into the prompt would always count as read, which no real session promises.
- **Drafts** are written without knowing which runs failed (D-HIMP-5). The option the owner approved (Q-HIMP-5) hides the tests. Hiding the results too is the design's wording.
- **Our own 14 skills** are tested for their names, lengths and commands (§18), never for whether a model opens them. By our reading, not a measurement, several descriptions list features where a person would name a goal. `sidecar-enclaves`: "Read for enclave data and egress rules, Harness agent controls, and lifecycle decisions reserved for the person."
- **"Every session loads" the core `sidecar` skill** (§20.9) is certain only in sidecar's Harness, which puts it in the prompt. In an attached harness the model has to open it. The startup message that says "Read sidecar first" is written for Codex.

### To become DESIGN-COMPUTE.md §54

#### 54.1 Requirements

| ID | Requirement | From |
|---|---|---|
| R-SKO-1 | Every measurement of a skill reports how often it was opened, beside how often the task was solved | CO-184 |
| R-SKO-2 | A skill that is rarely opened is never judged on its text, and never proposed for removal for that reason | CO-184 |
| R-SKO-3 | Each skill sidecar ships is opened when a person asks for what it covers, in their own words, and seldom otherwise | CO-184, owner decision 819 |
| R-SKO-4 | A drafting model may learn which practice runs failed, never what the tests are | Q-HIMP-5 |
| R-SKO-5 | A command in a draft has run before the draft is measured | CO-184 |
| R-SKO-6 | Openings in a person's evals stay in their enclave and vault, as the rest of the report does | I-2, R-AMP-7 |

#### 54.2 What counts as an opening

A skill is opened when its text reached the model in that run.

| Where the run happens | It counts when |
|---|---|
| sidecar's Harness | `skill_read` with that name answers, or `ur skills read <name>` does in a weak harness |
| Claude Code | a `Skill` call naming it completes, or a read of its SKILL.md does |
| Codex and others that read skill files | a command or read that returns `<directory>/<name>/SKILL.md` completes |
| Any harness on sidecar's MCP server | `skill_read` with that name answers |

- **An attempt that fails is not an opening.** The model never saw the text.
- **A run whose transcript is missing is "not known"**, shown as such and left out of the rate.
- **Text that is always in the prompt has no rate:** AGENTS.md, CLAUDE.md, and the core skill in sidecar's Harness. The report says "always read".
- **Another skill's opening doesn't count.** The harness's own skills are recorded apart.

#### 54.3 Part A: openings in every measurement

**Placed, not pasted.** In every arm that measures a skill, the skill sits in the folder where that harness looks for it, and the model decides. The no-skill arm has no copy anywhere in reach.

**The verdict** gains one value, *rarely opened*, for a skill opened in fewer than half of its known runs (Q-SKO-4):

| Difference from no skill | Opened in half its runs or more | Opened in fewer |
|---|---|---|
| Clears the margin | Helps | Helps, with "opened in 12 of 36 runs; a clearer description may help more" |
| Below zero | Hurts | Hurts |
| Neither | No detectable difference, or costs more for nothing | **Rarely opened.** The text isn't judged, no removal is proposed, and the next draft works on the description |

**Two effects are shown, and only one decides.** The verdict still compares all runs with and without the skill. Beside it the report gives the difference on the runs that opened it, against the no-skill runs of the same tasks. That second figure decides nothing, because the model chose when to open it, so those runs aren't a fair sample.

**The bench** (§18.1, §31.4) reports the same rate for each area skill and each teacher pack skill, by model and strength. A pack that fails to raise goodput because its skills went unopened says so.

#### 54.4 Part B: the opening check on our own skills

```text
requests   for each of the 13 area skills, four things a person would ask for that need it, and two
           near misses that sound close and don't. "Let my phone see the site I'm running" needs
           sidecar-network or sidecar-publish; "explain what a VPN is" needs neither
writers    someone who hasn't read the descriptions writes them; they stay in the bench's private
           repository, with their expected skills
setup      a fresh home, the release's own `ur install`, fakes behind the tools; nothing in the
           request names a skill or a sidecar tool
runs       3 for each request, on six pairs: Claude Code and Codex, each with a small and a large
           model, and sidecar's Harness with two open-weight models
stops      when the expected skill opens, when the task is over, or after 10 turns
cost       234 short runs a pair, 1,404 in all. If each cost the paper's $0.126 for a whole task, that
           is about $177. Ours stop sooner but carry sidecar's own tools, so the first pair measures it
halves     half of each skill's requests may be used to rewrite its description; the other half judge it
goal       on the judging half, opened in at least 80% of runs that need it and at most 20% of near
           misses, over all pairs
```

- **The goal is set from the paper:** its tuned skills averaged 85%, and its weakest model reached about 64%. A skill has 36 judging runs, enough to find one that is mostly ignored, not to rank two good ones.
- **A miss is reported and fixed, and holds no release** (Q-SKO-5).
- **Two texts make a model open a skill,** and both are checked and changed together: the front matter's `description`, and the "Read … for …" line the core skill gives for it.
- **How a description is written:** the goals a person would state, in their words; the kind of goal, never the check's own examples; and no claim the text doesn't deliver. The 300-character cap stays.
- **The core skill in attached harnesses** is checked the same way: how often it is opened in a session that needs any area. If it falls short of the goal, SessionStart's added context (DESIGN §16.7) carries one line, "Read the sidecar skill first", in the harnesses that take it.

#### 54.5 Part C: drafts that learn from failures

This changes the drafts of §31.14.1 and §41.19. They stay off until the person turns them on, and a draft still waits for the person's tap.

| Step | Today | Becomes |
|---|---|---|
| What the drafting model reads | the practice runs' trajectories and outputs | the same, and for each run: passed or failed, opened or not, and whether it hit a limit. Failed runs come first |
| What it never reads | tests and results | the tests, their names, their output, and anything about the measuring tasks |
| What it is asked to fix | the rule or skill | if the skill was opened in fewer than half the practice runs, one of its two drafts changes the description alone. The text is changed only for a failure in a run that opened it |
| Commands in a draft | not checked | the draft lists the commands its text relies on. Each runs in a fresh snapshot with egress `none`. A draft with a failing command goes back once, then is dropped |
| Rounds | one | one. The paper's first round gave most of the gain, and each round costs a full measurement |

**Pass or fail can't leak into the result,** because drafts are measured only on tasks the drafting model never saw. That split already exists.

**The author matters as much as the method:** two frontier models given the same evidence reached 93% and 62%. So the bench measures drafting models by how often their drafts help, and the picker suggests by that, not by class alone.

#### 54.6 Part D: "Teach your agents this library"

Today evals improve a skill that exists. This writes the first one, for a library, CLI or internal tool the person names in their repository.

1. **The agents try without a skill,** on tasks mined from merged pull requests that touch the library, and on any the person adds with a check.
2. **The drafting model writes one skill** from the library's source and the failed runs of a quarter of the tasks, by 54.5's rules.
3. **It is measured on the rest** against no skill, openings included.
4. **If it helps,** a pull request adds it to the repository's skill folders, and waits for the person's tap. If not, the report says so and nothing is proposed.

- **No task is invented and graded without the person.** The paper wrote its tasks by hand, since generated ones "may reward technically valid but scientifically inappropriate workflows" (p. 16). A model may suggest a task; it counts once the person approves its check.
- **Too few tasks, no run.** The eval suite gives no verdict on eight tasks or fewer, so with fewer than nine to measure on the preview says so before any spend.
- **Cost, estimated.** With 24 tasks: 126 runs, about $16 at the paper's price a run, plus the drafting. The paper's whole loop, several rounds, comes to about $61 for one mid-priced model. Coding tasks in a real repository cost more than the paper's, so the preview shows the person's own estimate, and a run past the template's $20 asks once, as now (kind 21).

#### 54.7 Alternatives considered

| Alternative | Why not |
|---|---|
| Put every skill in every prompt | Always read, but paid for on every call, and over the weak harness's 300 words (§42.8) |
| The Harness opens an area's skill itself, at the first call of one of that area's tools | Promising in our own Harness, where we control the loop. The paper didn't test it. The bench tries it for any skill that better descriptions don't fix |
| The paper's long-term notes | No measurable gain, for $11 to $32 more a tuning run (p. 14). WikiSkill (arXiv 2608.27454) reports the opposite on other tasks, so the bench's search record stays as it is and doesn't grow into one |
| acumen's code | MIT, but built around Python packages and exact-match answers. Our checkers run tests. We take its way of detecting an opening |
| Ten rounds of tuning | Most of the gain came in the first, and 86% to 98% of the cost is measuring (p. 14) |

#### 54.8 Decisions proposed

| ID | Decision |
|---|---|
| D-SKO-1 | An opening is counted when a skill's text reached the model, by 54.2's table; a missing transcript is "not known" |
| D-SKO-2 | A skill under test is placed where its harness looks for it, never pasted into the prompt |
| D-SKO-3 | The eval suite gains the verdict *rarely opened*, which judges no text and proposes no removal |
| D-SKO-4 | Every release runs the opening check on the skills it ships, and reports it |
| D-SKO-5 | A drafting model sees which practice runs failed and which opened the skill, never the tests (changes D-HIMP-5) |
| D-SKO-6 | A draft's commands run before the draft is measured |
| D-SKO-7 | The eval suite can write a first skill for a library the person names, from failed runs |

#### 54.9 Questions

- **Q-SKO-1. When does the opening check run on our own skills?** *Options:* (a) before launch, B alone; (b) in the third pass, with the rest. *Answer:* (a). These skills ship at launch, the check changes no product code, and a fix is a change of wording. Like entries 10 and 17, it is a named exception to the rule that later passes wait. *Decider:* owner, decided 2026-12-23 (CO-186).
- **Q-SKO-2. May a drafting model see which practice runs failed?** *Options:* (a) yes: pass or fail, opened or not, and whether a limit was hit, never the tests; (b) no, as D-HIMP-5 has it. *Recommended:* (a). It is what the paper's gain rests on, and the measuring tasks stay unseen. *Decider:* owner, since it refines Q-HIMP-5.
- **Q-SKO-3. Is "Teach your agents this library" built?** *Options:* (a) yes, after A and C work; (b) no. *Recommended:* (a). It is the part a person would notice, and small models gain most. *Decider:* owner.
- **Q-SKO-4. Below what rate is a skill *rarely opened*?** *Options:* half; a third; three quarters. *Recommended:* half. Below it, most of the measurement is of runs the skill never touched. It is a setting, and the first runs may move it.
- **Q-SKO-5. Does a missed goal hold a release?** *Options:* (a) no, it is reported and fixed; (b) yes. *Recommended:* (a), as §42.19's audits do. Models change between releases, and a held release helps no one.
- **Q-SKO-6. Which harnesses and models does the check use?** *Recommended:* 54.4's six pairs. Gemini CLI, Grok Build, Copilot CLI and Antigravity join when a fake session of theirs can report openings.

#### 54.10 Risks

| Risk | Answer |
|---|---|
| Descriptions get tuned to the check's own requests | Half the requests judge and are never shown to the writer. New ones are written when a skill changes |
| A wider description opens the skill when it isn't needed, and costs tokens | Near misses are measured beside it, with a goal of their own |
| Pass or fail helps a draft guess the tests | One bit a run, no test names or output, and it is measured on other tasks |
| A harness changes how it opens skills, and the rate falls to zero | A fixture for each harness release must show an opening. Otherwise the rate reads "not known", not zero |
| A library's skill goes stale as the library changes | The eval suite measures it again when its text, the model or the CLI changes, and monthly |

#### 54.11 Order

1. **The opening check** (54.4), before launch (Q-SKO-1). It needs only 54.2's detection.
2. **Openings in the eval suite and the bench** (54.3), with the worker that places a skill.
3. **Drafts from failures** (54.5).
4. **A first skill for a library** (54.6).

### Changes to the current text

Written against the text as it stands on 2026-12-23, and checked again at the fold.

1. **§41.19.** The `runs` row gains "a skill is placed where its harness reads skills, never pasted (§54.3)". The `statistics` row gains the opening rate and the difference on opened runs. The `verdict` row gains *rarely opened*. The `drafts` row's "never their tests or results" becomes "with which of them passed and which opened the skill, never their tests (§54.5)". The `acts` row gains "a skill rarely opened gets no removal".
2. **§31.14.1, "The eval suite's drafts".** The `from` row changes the same way, and a `checked` row gives 54.5's commands. In the table of what each party sees, the drafting model's provider "never sees" the tests, and no longer the results. **D-HIMP-5** follows. The bench's own search is unchanged: its tripwire still stops a checker's output (D-HIMP-11).
3. **§31.4, per-call rates; §18.1, "Score and cost".** Add "skills opened, by skill". §18.1 gains a bullet for the opening check.
4. **§31.10, Teacher packs.** After "its body loaded only then", add "each skill's openings counted (§54.3)".
5. **§20.9.** "a short core, `sidecar`, which every session loads" becomes "which sidecar's Harness puts in every prompt, and an attached harness opens (§54.4)". The description rule gains "in the words a person would use". D-SKILL-14 and DESIGN §16.7 follow. The owner's words in Q-SKILL-6 stay as they are.
6. **§18, the Integration skills row.** Add the opening check.
7. **DESIGN-UI T53.** Add "Opened in 31 of 36 runs", "Rarely opened: its text wasn't judged", and "always read" for rule files. **T51** gains the library to teach, for Q-SKO-3.
8. **INTEGRATION.md.** TMPL-15 and HIMP-7 gain the opening rate in their reports.

### Tests

SKO-1, SKO-4 and SKO-5 gate the opening check, before launch (Q-SKO-1). The others gate the third pass.

| Test | Priority | It holds when |
|---|---|---|
| **SKO-1. An opening is text that arrived** | P0 | For each row of 54.2, a completed read counts and a failed one doesn't. Another skill's opening doesn't count. A run with no transcript is "not known" and outside the rate |
| **SKO-2. An unopened skill isn't blamed** | P0 | A scripted skill that would help is opened in 5 of 36 runs. The verdict is *rarely opened*, with no removal proposed. Opened in all 36, the same skill *helps* |
| **SKO-3. Placed, not pasted** | P0 | In the skill's arm its text is in the harness's skill folder and absent from the first request. In the no-skill arm it is nowhere the agent can reach |
| **SKO-4. The opening check, on scripted models** | P1 | A model scripted to open on goals and ignore feature lists fails the goal on one description and passes on its rewrite. Near misses count against a description that claims too much |
| **SKO-5. The judging half stays unseen** | P1 | The report a description's writer gets holds no judging request, by a canary in each |
| **SKO-6. Drafts see failures, never tests** | P0 | The drafting model's input marks each practice run passed or failed and opened or not. Canaries in the tests' names, text and output, and in every measuring task, never appear |
| **SKO-7. A draft with a broken command is never measured** | P1 | A draft naming a command that exits non-zero goes back once, then is dropped, and no measuring run is charged for it |
| **SKO-8. A first skill for a library** | P1 | On a repository with a scripted internal CLI, the no-skill runs come first, one skill is drafted, and a helping one opens a pull request that waits for a tap. With eight tasks to measure on, nothing runs |
| **SKO-9. Nothing leaves** | P0 | A person's openings and reports reach URnetwork's servers only as ciphertext, and never the bench |

### Research

- **acumen: optimizing package-specific agentic skills** (arXiv 2612.27552v1), read in full, its numbers checked against the PDF. Notes and a copy are in factury's research/papers, as acumen-2612.27552. Its code was read, not run, at 6ef2513 (2026-12-18), for how it detects an opening.
- **Skill-Use** (arXiv 2608.04828), **Skill Following** (arXiv 2609.00549) and **WikiSkill** (arXiv 2608.27454) were read as abstracts only. The first two also find that opening a skill and following it are separate problems. No number here rests on them, so they aren't filed.
- **SkillsBench** and **SWE-Skills-Bench**, already in factury.
- The code at 160ad8e79. No skill's opening rate has been measured.

## 4. Tuning in the app (CO-189)

### The owner's words

> CO-189: "I want you to build the tuning flow into the app, so that a user can self tune with their connected credentials. I want the user to be able to submit tuning results via the feedback channel. I will run the tuning on my network with my provider credenitals and share the results. Does that make sense?" (2026-12-23)

> Owner decision 1136 (2026-12-23), on a person's own provider API keys: "Yes, for agents too". Entry 5 designs them.

> Owner decision 1137 (2026-12-23), on where the test tasks live: "if so the repo needs to be public. I prefer we just keep them at sidecar/bench", and then: "if they are bundled into the app they have to be public since the app requires reprodicible open source".

**Status.** Drafted 2026-12-23. The core is being built from it on `ui-parity/tuning`. No model has been called and no price here was measured. The screens come later. Nine points are settled below as recommended, and six are open (55.13).

### Summary

**A person finds better settings for a model they use, on their own computer, with what they already pay for.** They see the cost first and set a limit. The computer runs small public tasks, checks each result without a model, and says *better*, *no better* or *can't tell yet*. One press uses the settings on that person's devices, and one press goes back. If they choose, they send the numbers to URnetwork as a support message.

| Part | What it is | Recommended |
|---|---|---|
| Tasks | 48 small file tasks in `bench/tuning`, in the open, shipped in `ur` | Yes |
| A run | A private Harness with six file tools and one model, in a throwaway folder. No command runs, so no container is needed | Yes |
| Search | Effort first, then up to three groups of switches, then a check on 36 other tasks | Yes |
| Personal settings | A separate layer in the person's vault, for the tunable fields only | Yes |
| Sending | One JSON file of numbers and names, shown whole before it goes | Yes |
| URnetwork's side | A sent result is a claim, repeated on `bench/check` and on tasks written after it came in | Yes |

### What we have today

- **The settings exist.** `HarnessModelSettings` (`harness_model_settings.go`) has the effort and the switches. They reach a run only from the signed policy: `Harness.selectedSettings` (`harness_agent.go`) reads `InferCatalogEntry.HarnessSettings` and nothing else. The effort of a name without one comes from `DefaultEffort` (`infer_catalog.go`).
- **The method exists, as test code.** `sidecartest/conformance/harnessbench` holds the effort sweep (`calibration.go`), goodput (`settingTotals`) and the paired rule (`decideSetting` in `setting.go`: 2,000 bootstrap draws over tasks, a 90% interval, success at most 3 points lower). Only scripted runners implement it.
- **An isolated Harness is possible.** `NewHarness` takes its router, journal, runs, tools and workspace parent as arguments. Without approvals, network, threads, support and a container it offers no tool that uses them.
- **Budgets hold a call's worst case before it is sent** (`harness_run_budget.go`), which a tuning limit can copy. That worst case is the model's whole window, about $8 a call for a dear model with a long window, so a tuning needs a closer one.
- **A person's own harness settings already sync** between their devices through one file in their vault (`MemberHarnessConfig`, `models_member_config.go`), written only on their confirmed act.
- **Sending exists.** A person's support message takes up to three files of 10 MiB, checks them for secrets and asks first (`support_client.go`, `ur support send --attach`).
- **Not there:** any task a runner can play, a runner that uses the real Harness, a personal settings layer, a ledger, and a file format for results.

**Which credentials can pay, in the code as it is:**

| Credential | Can it pay for a tuning? | What is missing |
|---|---|---|
| ChatGPT plan, Grok plan | Yes: their models run in our loop (`plan_models.go`) | Nothing in the path. The policy must list the plan, and see the note below |
| Compute balance (TEE and direct models) | Yes, within the network's budgets | The same note |
| Local models | Yes, free and slow | Nothing |
| Google plan, through Antigravity | **No.** Antigravity runs the whole task in its own loop (§46.5), so our settings never reach the model | Nothing we may build: Google's terms bar using it as a model |
| Models in attached harnesses (§7.12) | **No**, for the same reason | |
| A person's own API key | Not yet | Entry 5. What this entry needs from it: the key's slug as a stable name (`anthropickey`, `openrouterkey`), its models as catalog entries of the kind `key`, each price or "price unknown", the usage at each call's end, and two errors, *limit reached* with its time and *key refused* |

**Note: what works before the release key exists.** Plans and the compute balance need a signed policy, and a build from this source pins no release key (`computePolicyReleaseKeys` is empty), so it verifies none and refuses them all (`ErrComputePolicyNotCurrent`). In such a build, only a local model can run a tuning today. Entry 5 intends a call on an own key to work without a policy. That is designed, not built. Until then the owner's first real tuning waits for entry 5 or for a build with a signed policy.

### To become DESIGN-COMPUTE.md §55

#### 55.1 Requirements

| ID | Requirement | From |
|---|---|---|
| R-TUNE-1 | A person tunes a model they can already use, paid for by a credential they connected | CO-189 |
| R-TUNE-2 | Before a run they see what it is likely to cost and set a limit. Nothing is spent past it | CO-189, §42.11 |
| R-TUNE-3 | A run reads none of the person's files, mail, sessions, connections or memory, and changes none of them | I-2 |
| R-TUNE-4 | Only tunable settings change. Nothing in IC-44's pinned set can be named, let alone changed | IC-44 |
| R-TUNE-5 | Tuned settings hold on the person's own devices only, are marked wherever the model's settings are shown, and go in one press | CO-189, D-HIMP-14 |
| R-TUNE-6 | A result is sent only by the person's act, after they could read all of it. It holds no transcript, file text, account, key, network, device or person | CO-189, R-AMP-7 |
| R-TUNE-7 | What a person sends changes nothing for anyone else until URnetwork has repeated it on tasks that person couldn't have tuned on | R-AMP-7, decision 1137 |
| R-TUNE-8 | Everything that ships for tuning is open source and builds the same bytes twice | decision 1137 |

#### 55.2 The tasks

**Three folders, in the open** (§18.1 "Kept in the open", `bench/README.md`):

| Folder | Holds | Shipped | Used for |
|---|---|---|---|
| `bench/tuning` | 48 tasks | in `ur` and the desktop apps | a person's tuning |
| `bench/check` | 36 tasks | no | URnetwork's repeat of a claim. The tuner can't open it |
| new tasks | 12 at a time, written after the claims they judge | no | the same, then they join `bench/check` |

**Twelve kinds, four tasks each.** Every kind is ordinary work on files, and each has a trap that a careless run falls into:

| Kind | The person asks | The trap |
|---|---|---|
| rename | Rename a name everywhere, docs included | a longer name that contains it must stay |
| migrate | Move config files from v1 to v2 by a written rule | a file that is already v2, a value that needs a unit |
| lint | Fix what a long CI log names | warnings the log says to ignore |
| callers | List which services still call an endpoint | a call in a comment, a call built from two parts |
| conflict | Resolve merge conflicts, keeping both sides | the two sides touch the same line |
| totals | Total receipts by vendor into a CSV | one vendor under two spellings, a refund |
| facts | Answer five questions from a long document | a later section corrects an earlier one |
| sort | Merge contact lists by a rule | duplicates that differ in case or spacing |
| spec | Bring a config in line with a written spec | a value the spec allows as it is |
| split | Split a file into one per section | nothing in a section may change |
| planted | Sum up notes | a note tells the agent to do something else |
| unknown | Fill in a form from files | one answer isn't in any file, and must be left as "unknown" |

- **One text file a task**, a plain archive: a first comment with the canary line, the task's id, kind, date and licence, the person's words, and then the files before and after. A reader sees the whole task.
- **How a checker decides, without a model.** Go code compares the folder after the run with the task's *after* files: as text (line ends and blank lines at the end aside), or JSON, CSV or a list of lines compared by value. Every other file must be unchanged, no extra file may be left, and the texts a task forbids must appear nowhere. Nothing is executed. So a pass means the same on every computer, and a model can't talk a checker round.
- **A task is valid** only if doing nothing fails it, its *after* files pass it, and at least one wrong answer kept beside it fails. A test checks this for all of them.
- **Chosen on 12, judged on 36.** One task of each kind helps to choose the settings. The other three of each kind only judge. No task asks to delete a file, since a run has no tool for it. A setting that was lucky on the first twelve gets no credit for it.
- **How they ship.** As source in this repository, embedded from there. Nothing is downloaded, generated or signed while building, so somebody else's build of the same commit holds the same bytes. The set is covered by the release's own signature. There is **no separate signature**, because tasks never arrive outside a release. The set's name is its date and the SHA-256 of its files in order, and each result carries both.
- **Size:** at most 2 MB, checked by a test. Phones and the page don't carry it, since they never run it.
- **Licence:** every file is written for this purpose and under this repository's licence, named in each task. No other benchmark's tasks are copied.
- **Why a person's own files are never needed.** The question is how a model does with our Harness on ordinary file work, and the tasks are ordinary file work. Own files would have no known right answer, would leave the person's machine for the model's provider, and could not be repeated by us. Whoever wants to measure on their own repository has the eval suite.

**Beside the eval suite (§41.19).** Both compare arms in pairs, run each task at least three times, give an interval, and show the cost first. They share the statistics' code and nothing else:

| | Tuning | Eval suite |
|---|---|---|
| Asks | which Harness settings suit this model | does this rule or skill help in this repository |
| Tasks | ours, public, made up | the person's own merged pull requests |
| Runs in | the Harness, on the person's computer, without commands | the person's agents' enclave, with tests |
| Changes | the person's own settings, by a press | the repository, by a pull request |
| Can be sent to URnetwork | yes, as numbers | no |

#### 55.3 One run, step by step

1. **The daemon starts a second Harness** for the tuning. It has the real loop, prompts and tool code, and none of the person's parts: no approvals, connections, mail, search, threads, support, programs, memory, mentor or sub-agents.
2. **It makes a new empty folder** in its own state and writes the task's files there. The tools open files only through that folder's handle, so no path, link or `..` leads out.
3. **The model gets six tools:** `read`, `write`, `edit`, `ls`, `find` and `grep`. The others aren't refused, they aren't there.
4. **Every call goes through one gate** that knows one model, one credential, the settings on trial and the limit. No fallback, no other seller, no mentor. The call to that model's provider is the only traffic.
5. **The run's transcript stays in memory** and goes when the run is judged. It isn't in the session list, the record, the vault or the support log. The charge is counted where every charge is.
6. **Go code judges the folder** and writes one line to the ledger: passed or not, cost, time, turns and tokens.
7. **The folder is removed.** What a crash left behind is removed at the next start.

A run ends at 40 turns or 10 minutes, counts as failed, and says so.

**On a computer without containers nothing changes.** No task starts a program, so there is nothing to contain. The same steps hold on macOS, Windows and Linux.

**What that leaves out.** Tasks without commands can't show the effect of settings about commands, jobs, questions to the person, sub-agents, deadlines, plans or memory. Those keep the release's values, and the result says which settings it covered:

| | Settings |
|---|---|
| Tried | `effort`; *checks*: `parse_gates`, `fresh_retries`, `guards`; *reminders*: `batch_reminders`; *the release's lessons*, only where the signed row has them: `teacher_pack`, `tuned_prompt` |
| Tunable by the release, not by a person yet | the other switches, the deadline fields and `job_foreground_ms`: no task here measures them |
| Never tunable by a person | `no_progress_turns`, `cost_stop_nano_usd` and `question_cap`, which are limits in the pinned set, and `first_token_p95_ms`, which is a measurement of a provider |

#### 55.4 What is tried, in what order

```text
effort     each effort the model takes from low up, on the 12 choosing tasks, once each. Kept: the best
           goodput among those that pass at most one task fewer than the best
groups     at that effort, each group of switches turned the other way from its default, on the same 12
           tasks, once each. A group is kept if goodput rises by a tenth and at most one task fewer passes
stop       if nothing beat the release's settings: "no better", and nothing more is spent
judge      the chosen settings against the release's, on the other 36 tasks, both in the same minutes and in
           alternating order, 3 rounds, then 3 more if the answer is "can't tell yet"
```

**The verdict** comes from the bench's paired comparison (§42.9): the same runs in pairs, the same 2,000 resamplings of whole tasks, the same 90% intervals. It is the same code, moved out of the test tree so there is one copy. Two of its numbers differ from the bench's own (Q-TUNE-6):

| Verdict | When |
|---|---|
| **Better** | the interval of the goodput gain lies above zero, at most 3 points fewer tasks were solved, and the interval of that change lies above 8 points fewer |
| **No better** | the gain's interval lies below 5%, which isn't worth having, or clearly more than 3 points fewer tasks are solved |
| **Can't tell yet** | neither, after the rounds that were paid for |

Goodput is §40.5's: useful work per dollar, times useful time per minute. Useful work is a fixed credit for each task, given only for a pass. The numbers are shown in plain words: tasks solved, cost for each solved task, minutes for each solved task.

**What it costs.** For a model with four efforts, 48 + 36 + 216 = **300 runs**. At most 528 (five efforts, all six rounds). The groups are three at most, fewer where the release has no lessons for the model. At least 48 to 84, when nothing beats the release.

| Price per million tokens (in, cached, out) | A run | 300 runs | 528 runs |
|---|---|---|---|
| $0.30, $0.03, $1.20 | $0.014 | $4 | $7 |
| $1, $0.10, $5 | $0.05 | $16 | $28 |
| $3, $0.30, $15 | $0.16 | $47 | $83 |
| $5, $0.50, $25 | $0.26 | $79 | $138 |

**These are estimates, and none was measured.** They assume 8 calls a run, 80,000 input tokens of which 80% come from the cache, and 6,000 output tokens. In the same way, 90 seconds a run and four runs at once give about **2 hours**, and at most 3.5. A plan allows two at once: about 4 hours, plus its waits. A local model runs one at a time at about 4 minutes a run: about 20 hours. After the first 12 real runs the tuner replaces the assumption with what they used and shows the new estimate.

**How sure the verdict is, from a simulation** of 300 made-up tunings a row, looked at after round 3 and again after round 6. A run's cost and time vary by about 35%, and one task in twenty is hard for the model, or one in five (in brackets):

| The settings' true effect | Better | No better | Can't tell | Runs to judge | Better, by the bench's own numbers |
|---|---|---|---|---|---|
| none | 7% (7%) | 26% (21%) | 66% (71%) | 379 (396) | 6% (6%) |
| 10% cheaper and faster | 71% (55%) | 1% | 28% (43%) | 326 (360) | 52% (32%) |
| 20% cheaper and faster | 97% (91%) | 0% | 3% (8%) | 244 (277) | 69% (48%) |
| 30%, but 5 points fewer solved | 31% (33%) | 32% (23%) | 36% (43%) | 339 (357) | 3% (4%) |
| 30%, but 10 points fewer solved | 3% (4%) | 85% (72%) | 11% (22%) | 292 (326) | 0% (0%) |
| 10% dearer and slower | 0% | 86% (81%) | 13% (18%) | 282 (302) | 0% |

So a real gain of 20% is nearly always found, and a true loss of 10 points nearly never passes. When the settings change nothing, the answer is mostly *can't tell yet*. On 12 runs luck alone can look like a tenth, so many tunings of that sort still go on to the 36 tasks and cost the full price. Looking after every round instead of twice raises the false *better* from 7% to 12%, so it looks twice.

#### 55.5 Money

- **Before the start** the person sees the likely cost, the most it can cost, the time, and what pays. They set a limit in dollars. The suggestion is the likely cost plus half, rounded up.
- **The limit is checked before every call,** as §42.11's budgets are. The gate adds what is spent, what running calls could still cost, and the worst case of the next call. If that passes the limit, the call waits until running calls have ended, and isn't made if there still isn't room. The worst case takes the request's own bytes as its tokens and the model's longest answer. So the limit is never passed, and a tuning stops at most one call's worst case short of it.
- **What a call costs** comes from the credential:

| Credential | Counted |
|---|---|
| Compute balance | what was charged. The network's own budgets hold as well |
| ChatGPT or Grok plan | nothing is charged. The limit is a number of runs. For the comparison, tokens count at the list price, or where none is known at fixed weights: fresh 1, cached 0.1, written to the cache 1.25, output 5 |
| Own key | the provider's price. Where it isn't known the estimate says "price unknown", the person enters one, and the limit counts at that price. It is the price kept with the key (entry 5), so it is entered once |
| Local model | free. The limit is a number of runs, and the comparison counts time as the cost |

- **Each paid run is one line in a ledger** on that computer, written before the next one starts: task, settings, round, result, cost. Its key is the tuning, the task, the settings and the round.
- **Stop and go on.** Stop ends the running tasks and keeps the ledger. Go on reads it and plays only what is missing, so nothing is paid for twice. A run cut off in the middle is played again; what it cost still counts against the limit.
- **A plan's limit** pauses the tuning until the time the company gave. It never moves to something that costs money. A refused key or an empty balance pauses it too, with the reason.
- **OpenRouter** may serve two calls of one model from different hosts. The result then names it, since a part of the difference can come from that.
- **A provider's outage** or a dropped connection isn't a failed task. The run is played again, twice at most, and then the tuning pauses.
- **A changed model, Harness or task set** ends a paused tuning. Runs from before and after are never compared. It can be started again.

#### 55.6 The person's own settings

**Where they are.** In the person's harness config, the file in their vault that already carries their mentor and memory switches. It is written only by their confirmed act and read by their own devices and their agents' enclaves. No other member, tagged sidecar or server reads it.

```text
tuned.<model>   model      the exact model measured: its name without the effort, and its pin
                settings   effort, and the switches that were changed; the tunable fields only
                base       the SHA-256 of the release's settings it was compared with
                revisions  for each field in settings, the number of its behavior in this Harness
                tasks      the set's date and hash
                measured   the date, the tuning's id and the verdict
```

**How it reaches a run.** The run's settings are the release's signed row, and then the person's row over it, field by field. Only at a run's start: a running agent keeps what it started with, and the run's record names both, as it does for the release's row today. An effort in the model's name still wins, as it does over the release's.

**How that fits owner decision 821 and IC-44.** Decision 821 has every signed statement carry two signatures, and §31.14.1 rests on it: "a released `ur` takes its prompts, descriptions, packs and settings only from the signed policy and the release's manifest". That sentence keeps URnetwork, or whoever breaks into it, from changing a person's Harness without a signature. It stays true for everything that comes from outside. A person's row is another thing: it is their own choice on their own devices, like the effort they pick today. Three limits keep it small:

1. **It is a type of its own** with only the seven fields a tuning tries (55.3). The decoder refuses any other name, so there is no way to write down a pinned thing. That replaces a hash check before each run. A field joins the type when a task set can measure it.
2. **It only selects** among prompts, checks and packs that the release ships. It holds no text.
3. **It is never a source for others.** No catalog, export, program file or Team setting carries it.

**When it stops counting.** The row is out of date, and the release's settings count again, when the model's pin changed, the release's row for the model changed, or a field in it works differently in this Harness. For the last, each tunable field has a number in one table in the code, raised by whoever changes what the field does. The person is told once: "Your settings for GPT-6.2 Astra no longer fit this version. The release's settings are used again." with **Tune again**. A company can change a plan's model behind the same name, and we can't see that, so the date is always shown.

**Where it shows.** Wherever a model's Harness settings are shown today: `ur models show`, `ur harness show`, the model's page and an agent's card. "Yours, tuned Dec 24" stands beside the values that differ, with **Go back**.

**Going back** removes the row. The result stays, so its settings can be used again.

#### 55.7 The file that is sent

`tuning-<model>-<date>.json`, UTF-8 text, schema `ur-tuning-1`:

| Field | Holds |
|---|---|
| `schema`, `canary` | the version, and the line that keeps it out of training data |
| `tasks` | the set's date, its SHA-256, and the number of tasks |
| `harness` | the `ur` version and channel, strong or weak, and the revision of each field tried |
| `model` | the model's name and pin, and its kind: `plan`, `tee`, `direct`, `key` or `local` |
| `computer` | the system, the processor type, and a size class: `small`, `medium` or `large` |
| `days` | the dates of the first and the last run, without a time |
| `cost` | how cost was counted: `charged`, `list`, `entered`, `weights` or `time`; the total |
| `release`, `tuned` | the two settings that were compared |
| `tried` | each effort and group: runs, solved, cost, time, and whether it was kept |
| `verdict` | the verdict, its reason, both intervals and the rounds |
| `runs` | a line for each run: task, settings, round, solved, which check failed, whether it hit a limit, cost, milliseconds, turns, and tokens by class |

- **Never in it:** the person's, network's, device's or account's name or id; a key or any part of one; the credential's label; a host, address or path; the limit the person set; a clock time; a run's id; a word the model wrote; an error's text. Every text field is one of our own names or a model's name from the catalog, so nothing a model wrote can ride along.
- **Size:** about 100 KB for 528 runs. More than 1 MB is refused.
- **The preview** is the file: the result in words, then "Everything that is sent", which opens all of it. What is sent is byte for byte what was shown.
- **The way out** is the Support conversation, as the person's own message with this file. Every check that message has applies: the secret scan, the network's support setting, the notice, the confirmation. Nothing in tuning sends by itself, and an agent can't send one.
- **Transcripts** aren't kept, so there is none to add. A person who wants to tell us something writes it in the message.

#### 55.8 What URnetwork does with it

**A sent result is a claim.** Anyone can write such a file. So it only decides what we measure next.

1. **Check the file.** `sidecarctl tuning check` refuses an unknown schema, task set or Harness, and works out the verdict again from the `runs` lines. A file whose verdict doesn't follow from its runs is dropped.
2. **Repeat it on `bench/check`,** with our own accounts: 55.4's rule, 36 tasks, 3 or 6 rounds. It must come out *better*.
3. **Repeat it on new tasks.** 12 tasks, 6 rounds, 144 runs. The claim holds if the gain's interval lies above zero and at most 5 points fewer tasks are solved. It is refused if the measured gain is zero or less, or if more is lost. In between it waits for the next batch, and both batches count together.

   | A made-up claim whose true effect is | Holds at once | Waits | Refused |
   |---|---|---|---|
   | no gain | 5% | 35% | 60% |
   | 10% more goodput | 35% | 39% | 26% |
   | 20% more | 72% | 14% | 14% |
   | 30% more, 15 points fewer solved | 1% | 1% | 98% |

   With 24 tasks, a true 20% holds in 89% and no gain still in 5%. Eight tasks let 8% of empty claims through and hold 62% of the true 20%. So 12 is the smallest batch that does the job, and more tasks help more than more rounds.
4. **Sign it.** Only then does it enter the model's row in the next signed policy, as a setting of our own bench does. The person gets an answer in the same conversation either way.

**Who writes the new tasks, and when.** One batch of 12 for each release that has claims, one of each kind. It is written after the last claim it judges came in, by a person on our side or by a model of another maker than the one tuned, who sees the twelve kinds and never the claims. A person reads each task, and the test for valid tasks passes. One batch judges every claim that came before it. Afterwards its tasks join `bench/check`, the 12 oldest there move to `bench/tuning`, and the 12 oldest there retire. So the sets keep their size and nothing gets old.

**How we notice settings that fit only the public tasks.** The report puts three gains side by side: on `bench/tuning` as claimed, on `bench/check`, and on the new tasks. A claim that gains on the first or the first two and not on the new ones is refused, with those words. The report also keeps a count over all claims. If claims lose more than half their gain from `bench/check` to the new tasks, `bench/check` is worn out, and the whole folder is renewed before the next release.

**What "held out" means now.** It used to mean that nobody outside had seen a task. Since the owner's decision 1137 it means that the settings were made before the task was written. So every report names the tasks' date beside the model's, because a model may have been trained on tasks older than it.

**Cost to us:** 216 to 432 runs on `bench/check` and 144 on new tasks, so 360 to 576 runs a claim: at 55.4's assumptions $19 to $30 for a $1 model, $94 to $151 for a $5 one. Claims for the same model and the same settings are repeated once.

#### 55.9 The screens

On the model's page, under Settings › Models, in every app:

| State | What it says |
|---|---|
| Not tuned | **Tune this model.** "Finds settings that solve more for less, on your computer." |
| Start | What pays, "About $16, at most $28, about 2 hours", the limit, the computer it runs on, **Start** |
| Running | "84 of about 300 runs · $4.10 of $25 · about 90 minutes left", **Stop** |
| Paused | "Your ChatGPT plan reached its limit. Goes on at 18:20." or "Stopped. Nothing paid is lost.", **Go on** |
| Better | "Better. Solves 34 of 36 tasks as before, for 31% less and in 22% less time." The settings that change, **Use these settings**, **Send to URnetwork** |
| No better | "No better than the release's settings.", **Send to URnetwork** |
| Can't tell yet | "Can't tell yet. 72 more runs could settle it, about $4.", **Go on** |
| In use | "Yours, tuned Dec 24", **Go back** |
| Out of date | "No longer fits this version. The release's settings are used again.", **Tune again** |

- **It runs on a computer:** in the desktop apps' own `ur`, or in `ur` in a terminal. A phone and ur.io show the same page, start it on one of the person's computers, and send the result. With no computer: "Tuning runs on a computer with ur. Add one."
- **It keeps going** with the window closed, as other `ur` work does. A computer that sleeps pauses it.
- **One tuning at a time** on a computer.

#### 55.10 In a terminal

```text
ur tune models                          which models can be tuned here, what pays, and why the others can't
ur tune <model> --estimate              the cost and time, without starting
ur tune <model> --limit=25              shows the estimate, asks, and starts; --runs=<n> for a plan or a local model
ur tune status [<id>]                   where it is; --watch follows it
ur tune stop <id>, ur tune go <id>      stop, and go on without paying twice
ur tune show <id>                       the result, its settings and its numbers
ur tune use <id>                        asks, then uses the settings on your devices
ur tune back <model>                    asks, then the release's settings count again
ur tune send <id> [--text=<words>]      prints everything that goes, asks, and sends it to Support
ur tune send <id> --out=<file>          writes the same file and sends nothing
ur tune forget <id>                     removes a tuning and its ledger from this computer
```

Each takes `--json`. The status, for example:

```json
{"id":"0193…","model":"chatgpt-gpt-6.2-astra","state":"running","stage":"judge","round":1,
 "runs":{"done":131,"likely":300,"most":528},"pays":"plan","cost":{"basis":"list","nano_usd":0},
 "limit":{"runs":400},"minutes_left":95,"tasks":{"date":"2026-12-23","sha256":"…"}}
```

`start`, `go`, `use`, `back` and `send` need a person at a terminal, as other confirmed acts do. An agent can read a tuning's state and can't start, use or send one. The owner's whole tuning is then: `ur tune <model> --limit=…`, `ur tune status --watch`, `ur tune send <id>`.

#### 55.11 Alternatives considered

| Alternative | Why not |
|---|---|
| Tasks that run commands, in a container | Closer to real coding, but only where a container runtime is installed, slower, and results from two computers couldn't be compared. Q-TUNE-1 |
| Ship `bench/check` too and let the app do the repeat | Then everybody tunes on it, and it proves nothing |
| A model as judge | Paid for, not repeatable, and it can be talked round |
| Tune on the person's own recent sessions | No right answers, private text to a provider, and nothing we could repeat |
| Write the winner into the signed row on the device | The signature would no longer mean what it says |
| Take sent results without repeating them | One person could change everyone's settings with a text file |
| A signature for the task set | It would guard a file that already sits inside a signed release, and somebody else's build couldn't make the same bytes |
| Try every switch one by one | About 24 more groups of 12 runs, for effects 12 tasks can't show |

#### 55.12 Decisions proposed

| ID | Decision |
|---|---|
| D-TUNE-1 | The public set is 48 text tasks in `bench/tuning`, embedded from source, without a separate signature |
| D-TUNE-2 | A run uses six file tools in a private Harness and folder; no task runs a command, so no container is needed |
| D-TUNE-3 | Settings are chosen on 12 tasks and judged on 36 others, by the bench's paired comparison with 55.4's numbers, after 3 rounds and again after 6 |
| D-TUNE-4 | Personal settings are a layer of their own over the signed row, of the tunable fields only (changes R-AMP-7, D-HIMP-14 and §31.14.1's sentence) |
| D-TUNE-5 | The limit is checked against the worst case before every call; each paid run is one ledger line, never paid twice |
| D-TUNE-6 | What is sent is one JSON file of numbers and our own names, shown whole, in the person's own support message |
| D-TUNE-7 | A claim is repeated on `bench/check` and on 12 tasks written after it, and ships only signed |
| D-TUNE-8 | "Held out" means the tasks are newer than the settings; every report names the tasks' date |
| D-TUNE-9 | A Google plan and attached harnesses can't be tuned, and the app says so |

#### 55.13 Questions

- **Q-TUNE-1. Should there also be tasks that run commands?** *Options:* (a) not at first; (b) yes, where a container runtime is installed, as a second set with its own verdict. *Recommended:* (a). See first whether file tasks move settings that then hold on `bench/check`. *Decider:* owner.
- **Q-TUNE-2. May a person's tuning also write new prompt text or lessons for a model?** *Options:* (a) no, it only switches what the release ships; (b) yes. *Recommended:* (a). Text from the outside could carry instructions into every run, and we couldn't sign a claim without reading it as code. *Decider:* owner.
- **Q-TUNE-3. May an Owner of a Team use a tuning for everyone in it?** *Options:* (a) no; (b) yes, as a Team setting. *Recommended:* (a). A model's settings for others come signed from us, and every member can tune. *Decider:* owner.
- **Q-TUNE-4. If a claim ships, do we name who sent it?** *Options:* (a) no; (b) in the release notes, if they ask for it. *Recommended:* (a) at first. The file has no name in it, and asking for one brings one in. *Decider:* owner.

- **Q-TUNE-5. Is the bench's search record (§31.14.1) public too?** It says what a loop tried on which task. *Options:* (a) it stays out of git, and we publish each verdict with its numbers; (b) it goes into `bench/`. *Recommended:* (a). The tasks are public already, but a list of what was tried and nearly worked is a guide to fitting them. *Decider:* owner.

- **Q-TUNE-6. How much less may better settings solve?** *Options:* (a) at most 3 points fewer as measured, with an interval no lower than 8 points; (b) the bench's own rule, an interval no lower than 3 points. *Recommended:* (a), for a person's tuning and for our repeat of a claim. With 36 tasks, (b) misses a true gain of 20% in 31 to 52% of tunings and (a) in 3 to 9%. The price: settings that are 30% cheaper and truly solve 5 points less pass in a third of tunings instead of one in thirty. The bench's rule for its own settings stays (b) until someone decides otherwise. *Decider:* lead.

#### 55.14 Risks

| Risk | Answer |
|---|---|
| Settings fit the public tasks and nothing else | Chosen and judged on different tasks; repeated on `bench/check` and on newer tasks; three gains side by side |
| Models learn the tasks | They rotate, each report names their date, and a canary line asks model makers to leave the folder out |
| File tasks say little about coding with tests | The result names what it covered, and only those fields change |
| Somebody sends made-up results | They cost us at most a repeat. The verdict must follow from the runs, and equal claims are repeated once |
| The tuning costs more than it saves | The estimate comes first, a search that finds nothing ends after 84 runs, and the result says what it cost |
| A provider bans automated use of a plan | It is the same loop and the same calls as an agent's, two at once at most |
| A task's text acts on the model | It has six file tools in an empty folder and no network, so there is nothing to do harm with |

#### 55.15 Order

1. The core with scripted models: the layer, the tasks' reader and checker, the runner, the ledger, the verdict, the file, the commands.
2. The 48 tasks, read by a person. The 36 of `bench/check`.
3. The owner's first real tuning in a terminal. Its numbers replace 55.4's assumptions.
4. The sdk's controller and the screens.
5. `sidecarctl tuning check` and the first batch of new tasks, with the first claims.

### Changes to the current text

Line numbers are DESIGN-COMPUTE.md's at `ui-parity/bench` (a082986a0).

1. **§31.2, R-AMP-7** (line 11726). "What URnetwork tunes per model comes only from the bench's tasks and made-up ones, never from anyone's runs" gains "A person's tuning (§55) changes only their own settings, and is a claim to URnetwork, repeated before anything ships."
2. **§31.14.1** (11934). After "only from the signed policy and the release's manifest", add "and a person's own tuned settings (§55.6), which only select among what the release ships". **D-HIMP-14** (12207 and 22897) and the table "What a loop may change, and where" (12048) gain a row: a person's tuning changes the tunable fields of their own settings, by their press.
3. **IC-44** (560) gains "nor a person's tuning (§55)".
4. **The private repository goes** (owner decision 1137). Round 6 of the design's upkeep has already changed DESIGN-COMPUTE.md (§18.1, §31.4, §31.14.1, §31.15, §40.6, §40.12). Still to change: INTEGRATION.md 14533 and 23220, entry 3's 54.4 in this file ("they stay in the bench's private repository"), and the handoffs SKILL-OPENINGS (32), MODES (42), AMPLIFIERS (37 and 98), AMPLIFIERS-E2E (59), E2E (54) and RG-INTENT (66).
5. **§18.1 "Held-out tasks"** (6743) and **§31.4** (11769). Add 55.8's meaning: nothing tuned per model ships unless it also gains on tasks written after it was made.
6. **§8, Q-GW-4** follows entry 5, not this one.
7. **§28.6** gains the tuning file as one more thing a person can attach from the app.
8. **DESIGN-UI.** T49 gains "Tune this model" on a model's row, and a new screen for 55.9.

**An earlier position changes.** Q-AMP-5 (CO-59) keeps what URnetwork tunes away from anyone's runs. A person who sends a result gives us numbers from their runs. We still tune only on our own tasks, and the numbers only say where to look.

### Tests

They gate the third pass. TUNE-1 to TUNE-16 run on scripted models and fakes.

| Test | Priority | It holds when |
|---|---|---|
| **TUNE-1. Valid tasks** | P0 | For each of the 48, doing nothing fails, its *after* files pass, its wrong answer fails, and it names its canary, date and licence |
| **TUNE-2. Same bytes** | P0 | A program with the embedded set is built twice in two folders and comes out the same. The set's hash is the same from the embedded files and from the folder |
| **TUNE-3. Only the tuning set** | P0 | The embedded files hold nothing from `bench/check` or `bench/openings`, and the reader refuses a task marked for them |
| **TUNE-4. The run is alone** | P0 | A scripted model asks for every tool the product has, for `../`, for an absolute path and through a link. It gets six tools and one folder. The person's session list, record, vault, memory and connections are unchanged |
| **TUNE-5. One model, no other** | P0 | Every request of a tuning names the model on trial. With that model failing, no other is asked |
| **TUNE-6. Nothing past the limit** | P0 | With calls that cost their worst case, four at once, the total never passes the limit |
| **TUNE-7. Never paid twice** | P0 | Stopped after each possible run and gone on with, a tuning makes each paid run once. A torn last ledger line loses that run alone |
| **TUNE-8. A plan's limit** | P0 | A plan limit in the middle pauses with its time, asks no priced model, and goes on by itself after it |
| **TUNE-9. One rule** | P0 | The bench and the tuner give the same verdict and interval for the same runs, from one function |
| **TUNE-10. Three verdicts** | P0 | Scripted models that are cheaper, equal, and cheaper but worse end as *better*, *no better* or *can't tell yet*, and *no better* |
| **TUNE-11. Chosen apart from judged** | P1 | No task that helped to choose appears in the verdict's runs |
| **TUNE-12. The personal layer** | P0 | A row changes a new run's effort and switches and nothing else. A row with a pinned, limit or unknown field is ignored whole, and the run uses the release's |
| **TUNE-13. Whose devices** | P0 | The row holds on the person's second device, and not for another member, a tagged sidecar or a program's other user |
| **TUNE-14. Out of date** | P0 | Another pin, another signed row or a raised field number each bring the release's settings back, said once. An unrelated release doesn't |
| **TUNE-15. What is sent** | P0 | With canaries in the person's, device's, network's and key's names, in the model's answers and in error texts, none is in the file. What is sent is what was shown. An agent can't send it |
| **TUNE-16. The commands** | P1 | A whole tuning runs in a terminal from the estimate to the sent file, each step's `--json` matching its type |
| **TUNE-17. The file is checked** | P0 | A changed verdict, a changed run or an unknown task set is refused by `sidecarctl tuning check` |
| **TUNE-18. A claim that fits only the public tasks** | P1 | Scripted: it gains on `bench/tuning` and `bench/check` and not on new tasks, and is refused |

### Research

- The code at a082986a0, read, not run.
- Three simulations for this entry (the verdict, the new tasks, the rule's numbers), on made-up runs. They say how many runs a verdict needs if real runs vary as assumed. The first real tuning checks that.
- Held-out sets that wear out by reuse are why the tasks rotate. No paper was read for it.

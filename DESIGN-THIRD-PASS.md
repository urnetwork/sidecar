# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. It follows that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass".

**Entries 1 and 2 are folded, and their text here no longer governs the build.** The owner asked on 2026-12-23: "Please update the design documents with all ammendemnts and changes". The design is DESIGN-COMPUTE.md §52 and §53, as it was built. What stays here is the evidence behind it: what was measured, what the reviews found, and the sources.

**Entry 3 is new and not folded.** None of it governs the current build, with one exception: its opening check, with 54.2's detector, runs before launch (CO-186). The rest waits for the third pass, and §54 is reserved for it in DESIGN-COMPUTE.md. Of its questions, only Q-SKO-1 is decided. The opening check is built on the recommended answers to Q-SKO-5 and Q-SKO-6, as [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) says, and both stay open. Q-SKO-4 waits with the eval suite's part. Q-SKO-2 and Q-SKO-3 are the owner's to answer, and the standing answer (CO-188) doesn't cover them, since the same note says not to start those parts on the recommendation alone.

**Entry 5 is new and not folded.** It reverses Q-GW-4: a person may connect their own provider API keys (owner decision 1136). §56 is reserved for it in DESIGN-COMPUTE.md, and §55 for entry 4. Its core is built beside it, on the answers to its questions, and nothing shows it to a person until it has been reviewed.

**Where a number went.** §52.1 to §52.9 and §53.1 to §53.11 kept their numbers in DESIGN-COMPUTE.md, so a code comment that names this file and a section, such as "DESIGN-THIRD-PASS §53.4", means DESIGN-COMPUTE.md's section of that number. Two numbers moved: the orders of work (once 52.10 and 53.12) are done or are in the lists of what waits, and the wait first numbered K-141 is K-143, since DESIGN-MCP.md on the main branch had already taken K-141 and K-142. Two owner statements moved as well, since entry 3's were published first: CO-187 (long sessions) was CO-184, and CO-188 (the standing answer) was CO-185, so a commit from before 2026-12-23's merge may name them by the old number.

## Entries

| # | Entry | Owner statements | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181 | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; DESIGN-DETAILS.md 8.2.11; the `sidecar-git` skill | folded |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183 | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §7.9, §12.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15, §42.11 and Appendix K; DESIGN.md §5.9 | folded |
| 3 | [Skills: opened, and helping](#3-skills-opened-and-helping-co-184) | CO-184, CO-185, CO-186 | 2026-12-23 | DESIGN-COMPUTE.md: a new §54, and edits to §18, §18.1, §20.9, §31.4, §31.10, §31.14.1 and §41.19; DESIGN.md §16.7; DESIGN-UI.md T51 and T53; INTEGRATION.md's TMPL-15 and HIMP-7. For the implementer: [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) | not folded; the opening check runs before launch (CO-186) |
| 4 | Tuning in the app | CO-189 | 2026-12-23 | DESIGN-COMPUTE.md: a new §55 | being written; the entry follows with its own commit |
| 5 | [Your own provider keys](#5-your-own-provider-keys-co-190) | CO-190 (owner decision 1136) | 2026-12-23 | DESIGN-COMPUTE.md: a new §56, and edits to the non-goals, §2.8, §6.3, §6.4, §8.12 (Q-GW-4), §9.13, §15.1, §16.4, §30.8, §30.10, §40.13, §46, §47.5 and §47.6; DESIGN-UI.md A6, T4, T7 and T49; the security page and the Bot page of the site | not folded |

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
writers    someone who hasn't read the descriptions writes them; they are in this
           repository, in `bench/openings/`, with their expected skills (amended, see below)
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

- **Amended 2026-12-23 ([owner decision 1137](DESIGN.md#od-1137)).** This part first said that the requests stay in the bench's private repository. The owner keeps all of the bench's tasks in this repository instead, in the open: “if so the repo needs to be public. I prefer we just keep them at sidecar/bench”. The rewriting half is in `bench/openings/rewrite/` and the judging half in `bench/openings/judge/`. Whoever rewrites a description, a model included, still doesn't read the judging half. If one did, new requests are written first.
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

## 5. Your own provider keys (CO-190)

### The owner's words

Owner decision 1136, 2026-12-23. Asked: "For tuning in the app, may people connect their own provider API key (for example Anthropic, OpenAI or a provider of open models), to be used for tuning runs only? Today the app connects ChatGPT, Grok and Google plans, and the design says a person's own API keys never go in." The owner chose **"Yes, for agents too"**.

The choice was explained to the owner as: "People could also run their everyday agents on their own keys. This reverses the earlier rule completely, and those runs would no longer go through your compute balance, so you'd earn nothing on them."

Asked the same day whether other agent programs, such as Claude Code or Codex, may use a person's own key through the app, as they may use a ChatGPT or Grok plan, the owner chose **"Yes, off at first"**. It is part of decision 1136 (Q-OWN-5).

**What the owner wasn't asked,** and is this design's reading or proposal: that Google, xAI, OpenRouter and an address of the person's own count too (the question's list was "for example"), and everything about limits, Teams and enclaves. That a program's switch needs a limit on the key is this design's rule, not the owner's words.

**Status.** Not folded. This is the design. What of it is in the core, and what only waits for a screen, is in `plan/OWN-KEYS.md` of the workspace that builds it, and moves here at the fold.

### Summary

A person types a key from Anthropic, OpenAI, Google, xAI or OpenRouter, or from any OpenAI-compatible service at an address they enter. The models they choose from it then work in sidecar's Harness, in tuning runs, and, if they turn it on, in other harnesses through the gateway. The provider bills them. URnetwork's servers see neither the key nor the calls, and nothing is charged to the compute balance.

It works like a plan (§30) wherever nothing speaks against it: one screen, the same sealing to the person's own devices, the same choice of exit, the same rules for programs and for other harnesses. Five things differ:

| | A plan | A key |
|---|---|---|
| What it costs | nothing for a call | the provider's price for each token, so a key has a monthly limit |
| Ending it | the login is ended at the company | removing it here doesn't end it: only the person can, on the provider's site |
| Its models | the company's list | the ones the person chooses, since one provider lists hundreds |
| Who the company is | two, fixed | five, and any address the person enters |
| A policy | must be verified and current | not needed. The hosts and texts ship with the app, and a policy can only take away |

### What we have today

- **Plans** (§30) hold a login as a `Connection` in a secret repo of the person's, sealed to each of their devices, and call the company directly by the exit the person chose.
- **Two API writers exist:** Chat Completions for the direct providers, and Responses for the plans. There is a writer for Anthropic's Messages (§50.10) and no reader of its stream on the calling side.
- **Budgets** count what the compute balance pays. A plan's calls count tokens and no money.
- **The rule being reversed:** Q-GW-4 and the non-goals say a person's own API keys stay out. "Changes to the current text" lists each place.

### To become DESIGN-COMPUTE.md §56

#### 56.1 Requirements

| Id | Requirement | From |
|---|---|---|
| R-OWN-1 | A person connects their own API key once, and its models work in the Harness and in tuning runs on every device that is theirs | CO-190, CO-189 |
| R-OWN-2 | Only a person enters, replaces, removes or limits a key. No agent, tool, MCP call, program or gateway caller can | CO-190; I-7 |
| R-OWN-3 | A key is never shown again, and never reaches a log, a record, an export, a support bundle, a tool's result or an agent's environment | the directive; §37 |
| R-OWN-4 | No URnetwork server sees a key, a prompt, an answer or a model's name | the directive; IC-2 |
| R-OWN-5 | A key is spent only where the person picked its model. It is never a default, a fallback or a second try | CO-190; Q-PLAN-5 |
| R-OWN-6 | A key's calls cost no compute balance, and a call on the balance never follows by itself when a key stops | CO-190 |
| R-OWN-7 | A key goes only to its own provider's host, over TLS, and never to a private address or to URnetwork | CO-190; IC-16 |
| R-OWN-8 | TEE only, a Team's floor, its rule on providers, and redaction hold for a key's calls as for a direct model's | §47; §37 |
| R-OWN-9 | What a key spent is counted on the person's devices, and stops at the limit they set | derived |

#### 56.2 The providers

Read in the providers' own pages on 2026-12-23 (sources below).

| Provider | Slug | Calls | The free check, and the list | What its list leaves out |
|---|---|---|---|---|
| Anthropic | `anthropickey` | Messages, `POST https://api.anthropic.com/v1/messages`, bearer, `anthropic-version: 2026-10-21` | `GET /v1/models` | prices |
| OpenAI | `openaikey` | Responses, `POST https://api.openai.com/v1/responses`, bearer, `store` false | `GET /v1/models` | everything but the id: window, efforts and prices |
| Google | `geminikey` | Chat Completions, `POST https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`, bearer | `GET /v1beta/models`, `x-goog-api-key` | prices, and which efforts |
| xAI | `xaikey` | Responses, `POST https://api.grok.com/v1/responses`, bearer, `store` false | `GET /v1/models` | nothing we need |
| OpenRouter | `openrouterkey` | Chat Completions, `POST https://openrouter.ai/api/v1/chat/completions`, bearer | the key at `GET /api/v1/key`, the list at `GET /api/v1/models`, which answers without a key | which efforts |
| An address | the person's label and `key`, such as `workkey` | Chat Completions, `POST <address>/chat/completions`, bearer | `GET <address>/models` | everything but the id |

- **Definitions ship in the core,** as a plan's come in the policy: hosts, paths, header, error codes and disclosure id. A key works in a build that holds no compute policy (Q-OWN-3). A policy the device has verified may turn a provider off or carry a newer disclosure, and never adds a host. **What a policy took away stays away.** The device remembers it with the newest policy it verified, past that policy's own end, so blocking our policy turns nothing back on. A device that knows it has verified a policy and can't read it uses no key.
- **What a list leaves out** comes from a table shipped with the release, with the page and the day each figure was read. A model in neither has "price unknown" and a window of 32,768 tokens marked "assumed", and the person can enter both.
- **xAI's host.** Its reference now gives `api.grok.com`. Older pages, and §30.3, give `api.x.ai`. The release check (§18) settles it with a real key of ours before this ships, and only one of the two is ever in the definition.
- **Google's own API** isn't used at first. The compatible one is in beta, but it is the form we already read, and it carries the thought signature that Gemini 3 and later refuse to go on without.
- **OpenRouter** passes the call to a host it picks. Every request carries `provider.data_collection: "deny"`, which keeps it off hosts that may train on what they get. The model never changes. Its lists of replacement models (`models`, `openrouter/auto`) are never sent. The host that answered is in the record.
- **Anthropic's key** goes as `Authorization: Bearer`, which its overview now gives first, with `x-api-key` as the older form. A key that belongs to the whole organization needs its workspace named (`anthropic-workspace-id`), so connecting asks for it when Anthropic says so.
- **A key in the wrong field.** Anthropic's and OpenRouter's keys say whose they are by how they begin (`sk-ant-`, `sk-or-`). One pasted in another provider's field, or beside an address, is refused before it is sent, since sending it would show one company the key of another. The other providers' pages don't promise a beginning, so theirs isn't checked.
- **No provider's hosted tools** (search, code, files) are ever asked for, as with plans.

#### 56.3 An address of the person's own

For a company's internal service, another aggregator, or a server they rent. It is a server that reads everything the agent sends, so its rules are stricter than a web fetch's.

| Rule | Why |
|---|---|
| `https` only. No user name, query or fragment. The path has only letters, digits and `-._~/`, and no `..` | one spelling for one place |
| A DNS name with a dot, never an IP address in any spelling (`127.1`, `0x7f.1`, `[::1]`) | an address can't hold a certificate people know, and most mean the local network |
| Never `localhost`, or a name under `.local`, `.internal`, `.lan`, `.home`, `.home.arpa`, `.corp`, `.intranet`, `.private`, `.test`, `.example`, `.invalid`, `.onion` or `.alt` | names of the local network, or of nobody |
| Never a name under the network's own domains, `ur.io`, `ur.network` or `bringyour.com` | a prompt must not reach URnetwork's servers or go round the network's own access rules |
| Never a listed provider's host, or a name under it | its own row has the right form and the right disclosure |
| Port 443, or a port from 1024 that a public exit passes | §22.4's rule, less 80 |
| **At each connection:** the name is looked up through the exit of the call, every address in the answer must be public, one private address refuses the whole answer, and the call dials an address that was checked. The list of what is public is the egress's one list (§22.4), without its exceptions | a name can be public today and `192.168.1.1` tomorrow |
| **Hidden spellings count as what they hide:** carrier-grade NAT (`100.64.0.0/10`), link-local (`169.254.0.0/16`, where clouds keep their metadata), `192.0.0.0/24`, multicast, the unspecified address, IPv4 inside IPv6 (mapped or compatible). Every NAT64 (`64:ff9b::/96` and the local prefix), 6to4 and Teredo address is refused, whatever is inside it | an IPv6 answer can lead to the router |
| No redirect is followed, no proxy setting of the device is used, and the certificate is checked against the platform's own public roots, over TLS 1.2 or later, and never one that a person or a company added to the device | the key goes to one place, and nobody in between reads it |
| The key belongs to that address. A new address needs the key typed again | nobody can point a stored key elsewhere |

**What the person is told,** before the key's field appears: "Whoever runs {host} can read everything your agents send there: your prompts, files and what tools return. URnetwork can't check who that is, or what they keep. Your key goes only to this address."

**Added certificate authorities.** Android keeps its own authorities apart from added ones, so there only its own count. On the other systems the core sees one list, and can't tell. There the address's disclosure says so: "If this device trusts a certificate your company or a program added, whoever runs that can read these calls too." The listed providers' disclosures say the same, for the same reason.

A model on the person's own network, such as a server at home, is refused by these rules. It is a good thing to want, and needs its own design: the person's own machine is a better place than any company's, and has another disclosure (Q-OWN-7).

#### 56.4 The key

```text
enter      in the app's or ur.io's own field, or `ur provider-key add <provider>`, which reads it from the terminal with
           the echo off. Never an argument, an environment variable, stdin that is not a terminal, a file, a chat
           message or a tool's input. A terminal alone proves nothing, since an agent can have one: the daemon holds the
           caller to the check `ur unlock` has, and refuses one under an agent program with the same sentence. White
           space around the key is removed. A line break, a quote or a space in it is refused, and so is one of fewer
           than 8 characters
disclosure the provider's full text first, and the person's yes (56.9), as for a plan
check      the free call of 56.2, by the exit its calls will use. Refused: nothing is saved. Unreachable: the person may
           save it unchecked, and it says so until a check passes. A list that answers without looking at the key, as some
           addresses do, is told apart by asking once without it: "This address answers without a key, so we couldn't
           check yours"
save       one owner-bound secret repo of the person's per provider or address, the key sealed to each of their consented
           devices (§25.6, §30.6). Eight addresses at most. An address with no list is saved unchecked, and its models
           are typed by hand
use        opened for one call, held by the daemon's secret matcher while open, and cleared after
replace    a new key for the same provider or address, checked first. The old one is overwritten in the same write
remove     one press removes it from every device: the record is marked removed and its sealed copies go in the same write,
           then the repo is deleted. The app then says what it can't do: "Removed from your devices. It
           still works until you delete it at Anthropic", with a link to the provider's page for keys
```

**What is kept** is a record of its own, not a `Connection`: three small files, none with a history, because each has another kind of writer.

| File | Holds | Written by |
|---|---|---|
| `provider-key.json` | the sealed key, and whether it is active, refused or removed | any of the person's devices, as it seals a copy for another |
| `provider-key-source.json` | the provider, or the address and its name; and a digest that ties them to this key | the device a key is typed on, only then |
| `provider-key-choices.json` | the limit and the chosen models | the device the person changes them on, only then |

evs proves to each reader which device signed the push that wrote a file. So the last two say on which device the person acted, which one file, or a `Connection`, could not. The digest is of the key and 32 random bytes sealed with it, so nobody can test a guess.

- **What a removed device wrote** falls under owner decision 1135. A key or an address typed on it never counts: the key has to be typed again. Its limit and its models count at their strictest, so no higher limit than the $20 a new key starts with, no model beyond the ones ticked for everybody, and none of its prices, until the person answers. An unattended run waits for that answer.
- **We can't end a key at its provider.** Ending one takes an administrator's key, which we won't ask for. This is the largest difference from a plan, so the last line of the removal says it.
- **A lost or removed device** may still hold an opened copy. Removing a device from the network stops new copies and removes its seal, and every key it held then reads "A device you removed had this key. Make a new one at Anthropic, and replace it here", until it is replaced or the person says it is fine.
- **A device that has no copy yet** says "Waiting for another of your devices", as for a plan. It never asks for the key again.
- **An agents' enclave** gets a copy only where the person turns it on for that enclave, off at first, with Cathedral's warning (§30.12). Until that switch is built, no enclave gets one, and one that asks is refused by the devices that hold it. A network's indexer enclave, a tagged sidecar and another member's device never do.
- **Two for one provider,** as when two devices connect it at once: every device takes the same one (the later typed), and one press removes both.
- **A provider's own words may repeat the key.** OpenAI's answer to a wrong key shows its beginning and end. So before an error of a provider is logged, kept or shown, every word is taken out that shares six characters in a row with the key, begins or ends as it does, or was shortened with stars or dots. Of an error only its message and its code are read. The rest is dropped, because OpenRouter's quotes the prompt.
- **In a chat by mistake.** A key pasted to an agent is caught as any token is (§37.7). The answer never offers to connect it, because that would make a chat message a way in.

#### 56.5 Its models, and their names

**The person chooses the models of a key,** when connecting it and later under Choose models. For the four labs the newest models that take text and tools are ticked. For OpenRouter and an address nothing is. At most 64 for one key.

**A name says it is a key:** `anthropickey-claude-opus-5-5-high` is the person's own key, where `chatgpt-gpt-6-3-astra-high` is their plan and `engy-claude-opus-5-5-high` is the compute balance. No catalog provider or plan may have a slug that ends in `key`, and no label may make a slug that is taken. A model's name is fixed when it is chosen, so adding another never renames it.

**In the picker** (§40.13) a key's models have a group of their own, "Your keys", after "Your plans" and before "Providers that see your work":

```text
anthropickey-claude-opus-5-5-high     Anthropic sees it · On your Anthropic key · $4 in / $20 out per M
workkey-qwen3-8-27b                   models.example sees it · On your "work" key · price unknown
```

- **Never by itself.** Nothing on a key is a default, a recommended row, an alternate (§6.3's `alternates`), a hedge or an automatic mentor, and no measured tag is lent to it. A person may pick one as their default or as a mentor, by its row, as any model.
- **An agent may choose it** for a child only where the person picked that key's model for the run, or listed it in `allow` for agents, as for any paid model.
- **Greyed, with the reason:** the key was refused, its limit is reached, this device waits for a copy, TEE only is on, or the Team doesn't allow it.

#### 56.6 Prices, the limit and what was used

- **Prices** come from the provider's list where it has them (xAI, OpenRouter), else from the release's table, else from the person. Fresh input, cache read, cache write and output are apart, with a second set above a prompt length where the provider has one. "Price unknown" is its own state and never 0. A person may enter 0 for a server that costs them nothing.
- **The limit is one amount a calendar month (UTC)** for each key. Connecting asks for it, with $20 filled in, and "No limit" is a choice the person has to make.
- **Before a call** the device holds its worst case: the request's bytes as input tokens, at the dearest input price, and the output it asks for. If that doesn't fit, the call isn't sent. **After it**, the provider's reported cost where it gives one (OpenRouter), else its token counts at the price. A call that ends with no counts settles at its worst case and is shown as "not reported".
- **A model with an unknown price can't be held to a limit.** With a limit set, it is refused until the person enters its price. With no limit it runs, and only its tokens are counted.
- **Several devices.** Each counts its own calls durably, and shares its total with the person's others in a small file of its own beside the key, about once a minute while it spends and rolled up by month. It is never in the key's record: a write a minute would rewrite the sealed key each time. Devices that work at the same moment can pass the limit by what they spend in between, and the screen says so beside the field: "Set a limit at {provider} too. That one is exact."
- **The run's own cap** (§7.4) counts a key's calls, since the person set it in money. The agent, device and network budgets of the compute balance don't.
- **What was used** is under the key: this month, all time, by model, in tokens and "about $x". It is read from the person's own record. It is never in the compute balance's spend, never on a statement and never sent to URnetwork.

#### 56.7 When a key stops

| What happened | How it is told | What the agent does |
|---|---|---|
| The person's limit is reached | `key_limit`, reason `limit`, the month's end | stops and asks: raise the limit and go on, a local model, or a paid model with its price |
| The provider's own limit or an empty account (402, or 429 with a spending code) | `key_limit`, reason `provider`, the time if it gave one | the same, but "raise it at {provider}" |
| Anthropic's 400 for a limit the person set in its console, which has no code of its own | `request_refused`, with Anthropic's own words | stops and shows them |
| The key is wrong, expired or deleted (401, or a 400 that says so) | the free check is asked once. If it fails too, `key_refused`, and the key stops on every device | stops and asks: replace the key and go on, a local model, or a paid model with its price |
| Too many requests (429 with a short wait) | nothing to the person | waits as long as the provider says, up to a minute, and tries the same call again |
| The model isn't open to this key (403, 404) | `model_unavailable`, naming it | asks for another model |
| A region the provider doesn't serve (403 with that code) | `key_region` | says so, and offers another exit. It never changes the exit itself |

Nothing is called and nothing is charged until the person answers. Where nobody is attached the run stops with the reason and tells them. "Wait until the month ends" is not offered: the person can start the run again.

#### 56.8 The calls

- **From the device to the provider,** by the exit the person chose for that provider (§30.8). At first that is "this device", as for a plan: the key already says who is calling, so another address hides little, and a new country at every call gets some accounts refused. No URnetwork server is asked, no ticket is issued, and no hold or charge is written.
- **Each request holds** the provider's model id, the messages, the Harness's tools as functions, and the limits. No field names the person, the device, the run or the network.
- **Reasoning is sent back** to the provider that made it and to no other: Anthropic's thinking blocks with their signatures, encrypted reasoning items, Gemini's thought signatures, OpenRouter's `reasoning_details`. It stays sealed in the session as a plan's does.
- **Caching.** Anthropic is asked for automatic caching with its shortest lifetime. The others cache by themselves. The key is the person's alone, so no salt is added.
- **Before each send,** after any wait for an exit or an answer, the device checks again: the key's record, the person's `allow`, the network's rules, the run's marks, the disclosure and the limit.

#### 56.9 Who reads it, and the rules that hold

**Disclosures** are a family of their own, `key:<provider>`, label `none`, acknowledged by the person alone. No network acknowledgment stands for one. The texts ship in the core, English first, and a verified policy may carry a newer version.

```text
key:anthropic · version 1 · none: not in a TEE · asks before connecting
Summary: Uses your own Anthropic API key from your own devices. Anthropic reads everything in these conversations.

Could be exposed
- Everything in the conversation, your prompts and files, the tools' results, and the mail and
  calendar items the agent reads, goes in plaintext to Anthropic, under your account and your
  contract with it. Its API page says retained data is never used for training without your
  permission, and that some models require it to keep what is sent for 30 days.
- Each call costs you money at Anthropic. A limit here counts only what your devices run through URnetwork.
- Anyone who can use one of your devices unlocked can spend from your key, and so can an agent you run on it.
- Removing the key here doesn't end it. Only you can, in Anthropic's console.
- Anthropic sees the address your calls leave from, which you choose: this device's unless you change it.
- If this device trusts a certificate your company or a program added, whoever runs that can read these calls too.
- If you use ur.io, the key is kept in that browser too, encrypted.

Private
- URnetwork's servers never see your key, your prompts, the answers or which model you use.
- Your key is encrypted to your own devices. No other member of your network can open it.
```

The certificate's line is left out on Android, where only the system's own authorities count. The others are the same but for the company's name and the first item's last sentence:

| Id | That sentence |
|---|---|
| `key:openai` | "OpenAI says it doesn't train on what the API gets unless you opt in, and may keep it for up to 30 days to look for abuse." |
| `key:gemini` | "If your key's project has no billing, Google uses what you send to improve its products and people may read it. With billing on, it doesn't. We can't tell which yours is." |
| `key:xai` | "xAI says it never trains on what the API gets without your permission, and keeps it for 30 days to look for abuse." |
| `key:openrouter` | "OpenRouter passes each call to a company it picks, and both can read it. It says it doesn't store your prompts unless you turn that on. We ask it to use only companies that don't collect data for training." |
| `key:custom` | "Whoever runs {host} can read everything sent there. URnetwork can't check who that is, or what they keep." |

- **TEE only** and a network floor of AP refuse every key, before anything is asked or sent, and hide its models.
- **A Team's rule on providers** (`compute.providers`, §16.4) holds by slug. An admin who has a list has left keys out until they add them: `anthropickey`, `openaikey` and the others, and `customkey` for every address a member enters. With no list, any key is allowed, as any plan is. **So yes, an admin can forbid own keys**, with the list there is (Q-OWN-2). An admin never sees a member's keys, or whether they have one.
- **A Team's rule on exits** (`compute.egress`), residency, and `limited_use` marks hold as for a plan. A run that read limited data reaches no key.
- **Redaction** (§37) is the same: a value redacted is gone from what is sent, and §37.10's list of where a value already went names the provider.

#### 56.10 Programs, other harnesses, tuning

- **A program or schedule** uses a key only where the person picked that model for that program, as for a plan. An imported one that names a key's model asks. The schedule's card adds: "Nobody is watching these runs. They spend from your Anthropic key." **An unattended run needs a limit on the key and a known price,** which is stricter than a plan, because this costs money.
- **Other harnesses, through the gateway** (the owner: "Yes, off at first"): one switch for each key, harness and computer, as for a plan. The words are different, because no provider forbids it: "Claude Code on this computer can then spend from your Anthropic key, up to its limit. URnetwork keeps a full, encrypted copy of these calls in your own vault." Two things speak for care, and neither for refusing: the harness spends money without showing it, so the switch needs a limit on the key; and any program running as the person on that computer can use the harness's token, so the limit is what bounds the loss. A harness that has its own setting for a key can keep using that, and then sidecar sees none of it.
- **Tuning** (§55) uses a key's models as catalog rows, with their prices and limit. The tuning's own spending cap and the key's limit both hold, and the lower one wins.

#### 56.11 Each surface

| | Computers | Phones | ur.io |
|---|---|---|---|
| Enter, replace and remove a key; limit; choose models | yes, and with `ur provider-key` | yes | yes |
| Use it in the Harness | yes | yes | yes |
| "This device" as the exit | yes | yes | no: a page can't open its own connections, so its calls leave by `auto` or an exit the person picks |
| Other harnesses through the gateway | yes, each computer its own switch | shows them | shows them |
| An enclave's copy | yes | yes | yes |

- **ur.io may take a key** because it may already hold a copy of one, in the same Worker, and typing it there adds no new reader. The field belongs to the Worker's origin, the page's scripts never get the value, and the browser is not asked to save it as a password.
- **Phones** make the calls themselves. App review rules for keys typed into an app are checked before the first store submission with it (Q-OWN-6).

#### 56.12 Who sees what

| Who | Sees |
|---|---|
| The provider, or whoever runs the address | the whole conversation, under the person's account, and the address of the chosen exit |
| OpenRouter's chosen host | the conversation, without the person's account |
| The exit | the provider's host name, times and sizes |
| URnetwork's servers | of the key, the sealed record's size and times. Of the calls, nothing |
| Other members, admins, tagged sidecars | nothing |
| The person's agents | that a model with that name exists. Never the key, its limit, or how to change either |

#### 56.13 Alternatives considered

| Option | For | Against | Verdict |
|---|---|---|---|
| Tuning runs only | the smallest change | the owner chose agents too | rejected (CO-190) |
| A `Connection` of kind `key`, as plans have | one kind of record | any device rewrites it as it seals a copy, so nobody could tell which device a key, an address or a limit came from; and a connection's account, scopes and tokens would all be empty | a record of its own, kept by the same keeper |
| A key kept on one device only | nothing to share | typed again on each device, and a phone could never use it | rejected, as for plans |
| The definitions in the signed policy, as for plans | one place; a provider can be corrected in a day | a key then waits for a policy that has nothing to say about it, and a source build could run none | the core, with a policy able to take away |
| Chat Completions for all | one form | Anthropic's compatible API refuses adaptive thinking, and OpenAI names only Responses for its new models | the provider's own form where we have one |
| All of a provider's models in the picker | nothing to choose | OpenRouter lists hundreds, and OpenAI's list has models that draw and speak | the person's choice, with the labs' ticked |
| Any URL, as a developer tool would take | a model on the local network works | an agent's text could steer a stored key to a router's page or to a cloud's metadata address | public names only; Q-OWN-7 for the rest |
| No limit, as the provider has its own | less to build | the providers' limits are per project or organization, and an agent spends quickly | a limit for each key, asked for |
| The limit counted by a URnetwork server | exact across devices | it would tell us who uses which provider and how much | counted on the devices |
| Our servers make the call, so the person's address is hidden | one address | plaintext on a server | against the directive |

#### 56.14 Decisions proposed

| Id | Decision |
|---|---|
| D-OWN-1 | A person may connect their own API key for Anthropic, OpenAI, Google, xAI and OpenRouter, and for any OpenAI-compatible address, and use it for agents, tuning and, by a switch that is off at first, other harnesses (owner decision 1136). Replaces Q-GW-4's answer |
| D-OWN-2 | A key is a record of its own, sealed to the person's own devices like a plan's login, and entered only by a person. What a removed device wrote of it doesn't count (owner decision 1135) |
| D-OWN-3 | The providers' hosts, error codes and disclosures ship in the core. No compute policy is needed. A verified one can only take away, and what it took away stays away |
| D-OWN-4 | An address must be `https` with a public DNS name. Every connection checks every address of the answer and dials one it checked. URnetwork's and the network's own names are refused |
| D-OWN-5 | A key's models carry a slug ending in `key`, have a group of their own in the picker, and are never a default, a recommendation or a fallback |
| D-OWN-6 | Each key has a monthly limit the person sets, counted on their devices from prices that may be unknown, never as 0 |
| D-OWN-7 | At a limit or a refused key, the run stops and asks. Nothing moves to another paid model by itself |
| D-OWN-8 | A Team's admin can forbid own keys with `compute.providers` |
| D-OWN-9 | An unattended run and a gateway switch need a limit on the key and a known price |
| D-OWN-10 | Calls leave by "this device" at first, as a plan's do |
| D-OWN-11 | No text of a provider's error is logged, kept or shown before the key and any shortened form of it are out |

#### 56.15 Questions

- **Q-OWN-1. What does the limit field hold when a person connects a key?** *Options:* (a) $20 a month, with "No limit" as a choice; (b) empty, and the person must choose; (c) no limit. *Recommended:* (a). An agent can spend $20 in an afternoon, so a first surprise stays small. *Decider:* owner. **Answered as recommended (2026-12-23, the owner's standing answer for small choices).**
- **Q-OWN-2. How does a Team's admin forbid own keys?** *Options:* (a) with the list of allowed providers they have; a Team with no list allows keys, as it allows plans; (b) a new switch, "Members' own keys", in the network's signed rules; (c) keys are off in every Team until an admin allows them. *Recommended:* (a) now, shown as one switch on the Team's page that writes the list. It needs no new signed rule that older versions wouldn't know. *Decider:* owner. **Answered as recommended (as Q-OWN-1).**
- **Q-OWN-3. May a key work in a build with no compute policy?** *Options:* (a) yes; (b) no, as a plan. *Recommended:* (a). The policy guards what URnetwork pays for and vouches for, and a key is neither. It also lets a tuning run happen before the release key exists. **Answered: (a) (2026-12-23),** and what a verified policy has taken away stays away (56.2).
- **Q-OWN-4. Which aggregator of open models comes first?** *Options:* OpenRouter; Together; Fireworks. *Recommended:* OpenRouter. Its list has prices, windows and features, its key check is free and tells the key's own limit, and it can be told to keep off hosts that collect data. The others work through an address. *Decider:* owner. **Answered as recommended (as Q-OWN-1).**
- **Q-OWN-5. Do other harnesses get a key's models through the gateway in the first version?** *Options:* (a) yes, off at first, a switch each; (b) later. *Recommended:* (a), as for plans. **Answered by the owner, 2026-12-23: "Yes, off at first"** (part of decision 1136). The switch needs a limit on the key, which is this design's rule.
- **Q-OWN-6. Do the phone apps take keys from their first version with it?** *Options:* (a) yes, after reading both stores' rules on content bought elsewhere; (b) computers and ur.io first. *Recommended:* (a). *Decider:* owner, with counsel for Google's terms, which allow only paid use in the EEA, Switzerland and the UK. **Answered as recommended (as Q-OWN-1): after the stores' rules are read.**
- **Q-OWN-7. A model on the person's own network?** *Options:* (a) not now, a design of its own; (b) allow private addresses behind a warning. *Recommended:* (a). *Decider:* owner. **Answered as recommended (as Q-OWN-1).**

#### 56.16 Risks

| Risk | Answer |
|---|---|
| A stolen device spends from the key | the seal is removed with the device, the app says to make a new key, and the provider's own limit still holds |
| An agent is talked into spending | the monthly limit, the run's cap, and no way for an agent to change either |
| A price in the table is old | each has its day, the provider's bill is what counts, and the screen says "about" |
| A key without billing at Google trains Google's models | the disclosure says so, and the connect sheet asks for a project with billing on |
| A provider changes its API | the release check reads each one against a key of ours, and a policy can turn a provider off |
| People confuse these keys with URnetwork's own API keys (Account › API keys) | they are called "provider keys" everywhere, and sit with Plans |
| Somebody blocks our policy to turn a provider back on | the device remembers what the last one took away |
| A company's own certificate authority reads the calls | said in the disclosure where the system doesn't tell it apart; refused on Android |
| Less is spent from the compute balance | the owner knew it when choosing |

#### 56.17 Order

1. The key's record, its address rule and its check.
2. The three forms of call, on fake servers.
3. Models, picker, router, disclosures and refusals.
4. The limit, use and `ur provider-key`.
5. The sdk's controller and the screens.
6. The gateway's switch, enclaves' copies and the release check with keys of ours.

### Changes to the current text

Read on 2026-12-23 at 6aa487da5 (this repo), and in the other repos as the workspace had them that day. This entry changes none of them.

**In this repo:**

1. **DESIGN-COMPUTE.md:377**, non-goals: written for round 6 (494f1b992). "A person's own API keys … stay out of the gateway" now says that they reach it only where the person turns that on for a program (§56.10).
2. **DESIGN-COMPUTE.md:3985**, Q-GW-4, its row in Appendix B (**:23355**), the table of superseded answers and Appendix H's **:25017**: amended for owner decision 1136, with Q-OWN-5's answer.
3. **DESIGN-COMPUTE.md:11567** and **:11660** (§30.10, D-PLAN-6), "the gateway still forwards no API key of the person's": amended the same way. Each of 1 to 3 says "not built yet", which goes when it is.
4. **DESIGN-COMPUTE.md:9025** and **:23468** (Q-CTXH-14): its answer stays, since it is about a harness's own calls. Its reason "(b) reverses Q-GW-4" no longer holds. What is left is that keys would sit with the harness unasked.
5. **DESIGN-COMPUTE.md:20102, :20127, :20157, :20345, :20385** and Appendix G's **:24963** (§46, Google AI plans): the person's own Gemini key was a route not taken "since Q-GW-4 keeps it out". Each gains "open since CO-190 (§56)". The choice of Antigravity for the plan stands. That a Gemini key counts is this design's reading of the owner's "for example".
6. **§2.8**: the row `key:<provider>` in the table of ids, and one sentence: own keys add nothing to what URnetwork's servers see. The rule that a text comes from the policy alone gains its one exception, the `key:` texts that ship in the core.
7. **§6.3**: the kind `key`, and that no provider's slug ends in `key`. **§6.4**: the path that asks no broker. **§9.13**: a key's use is not spend. **§15.1**: `ur provider-key`. **§16.4**: `compute.providers` may name key slugs. **§30.8**: keys start at "this device". **§40.13**: the group "Your keys". **§47.5 and §47.6**: the route and that TEE only closes it.
8. **DESIGN-UI.md**: A6 (Plans) becomes "Plans and keys", with a sheet to connect and a page for each key; T4 and T49 gain the group; T7 says that keys are not in it.
9. **DESIGN.md** §2.6, the table of keys: a row "A person's own provider API key (DESIGN-COMPUTE.md §56) · sealed to each of the person's own devices, in an owner-bound `secret`; opened in the daemon for one call · the holder of an unlocked device, an agent running as the person, and the provider; it isn't ended by removing it here".
10. **DESIGN-COMPUTE-AMENDMENTS.md:149** (QD-1309 confirms Q-GW-4) and **research_notes/Frontier labs and data use/sidecar-promise.md:27** (point 5) are records of their day. They get a pointer, not new words.

**On the site** (mmm):

11. **ur.io/astro/src/config/whereWordsGo.js:12** (English; its other five languages follow in the same file), the security page's table of who can read a prompt. It is a full list of routes, so it gains a row after "Your own plans": "Your own provider keys · You connect a key from Anthropic, OpenAI, Google, xAI, OpenRouter or an address you enter, after seeing who reads what you send. TEE only blocks this route. · That company, and with OpenRouter the one it picks". The Bot page holds the same rows from localizations (**keys/site_bot_page_words_plans_what.yaml:2** and its neighbours), and ur.io/react/tests/bot-readers.test.mjs checks that they agree.
12. **ur.io/SITEMAP.md:46**: "On every plan, remote models, enclaves and web search draw on a compute balance" needs "unless you use your own plan or key".
13. **outbound/PLAN.md:319 and :376** (what may be said of the frontier labs): keys join plans and harnesses in the list of routes that "Disconnect your data" is never said of.

**In the apps and localizations.** No sentence says that keys can't be connected. These have to change because they name only plans: **localizations/keys/account_plans.yaml:2** ("Plans"), **keys/coming_plans_line.yaml:2** ("Your own ChatGPT and Grok plans: …"), and the picker's sections (**keys/models_section_plan.yaml:2**, which gets a sibling for keys). The Account row "API keys" (URnetwork's own) keeps its name, and nothing here may be called just "API keys".

### Tests

The gate is "third pass". P0 rows also gate the first build that shows the feature.

| Test | Priority | It holds when |
|---|---|---|
| **OWN-1. Only a person** | P0 | A key is refused from an argument, a pipe, an MCP call, a tool, a gateway caller, a program, an unconfirmed daemon call, and a terminal that an agent program holds. It is taken from the person's own terminal and from the app's field |
| **OWN-2. Seen by nobody** | P0 | A canary key is in no log, record, error, listing, support bundle, tool result, child process environment or server-side capture, after a connect, a call, a refusal, a panic and a removal. A provider's error that repeats it, whole or shortened, leaves nothing of it in any of them |
| **OWN-3. One key, all devices** | P0 | Connected on one device it works on the person's second, never on another member's, a tagged sidecar or an enclave without its switch, even where one of these asks for a copy |
| **OWN-4. Removed everywhere** | P0 | After one press no device calls with it, no sealed copy is left, and the page to end it is shown |
| **OWN-5. The address rule** | P0 | Every row of 56.3's table is refused in every spelling tried, the hidden ones of IPv4 inside IPv6 among them. A name that answers a private address, or one public and one private, is never dialed. A name that turns private between two calls stops at the second |
| **OWN-6. The key goes to one place** | P0 | A redirect to another host gets no request. No other provider's fake ever sees the key |
| **OWN-7. The three forms** | P0 | Text, tools, several calls at once, reasoning sent back, an error in mid-stream, a cut stream and a missing usage each end as they should, on fakes that speak each provider's documented form |
| **OWN-8. Never by itself** | P0 | With a key connected, no default, recommendation, alternate, hedge, failure choice or child agent reaches it without the person's pick |
| **OWN-9. No silent move** | P0 | At a limit, an empty account and a wrong key, nothing else is called and nothing is charged until the person answers |
| **OWN-10. The limit** | P0 | Calls stop before they pass it, across a restart, with parallel calls, and with a call that ends without counts. Two devices pass it by no more than what they had not shared |
| **OWN-11. Unknown isn't zero** | P1 | An unknown price is shown as unknown, refused under a limit, and never added up as 0 |
| **OWN-12. The rules hold** | P0 | TEE only, a floor of AP, a provider list without the slug, a rule on exits, and a `limited_use` mark each refuse before anything is sent |
| **OWN-13. The disclosure** | P0 | Nothing is sent before the person's own acknowledgment of the current version. A network's doesn't count. A policy may raise the version and turn a provider off, and can't lower one or add a host |
| **OWN-14. Unattended** | P1 | A schedule runs on a key only where the person picked it, with a limit and a known price |
| **OWN-15. Nothing of ours is asked** | P0 | A whole run on a key makes no broker call, no hold and no charge, and works with no compute policy |
| **OWN-16. A removed device** | P0 | A key or address typed on a device that was removed since is never used, nor one it put into the record. Its limit, models and prices count at their strictest until the person answers, and the answer must be to what was shown |
| **OWN-17. A policy only takes away** | P0 | A provider that a verified policy turned off stays off with no policy to be had, with an expired one, and after a restart. With no policy ever seen, keys work |
| **OWN-18. Certificates** | P0 | A certificate for another name, or from an authority the platform doesn't ship, ends the connection before the key is sent. Where the platform can't tell, the disclosure says so |

### Research

Read on 2026-12-23. No provider was called and no key was used.

- **Anthropic:** [overview](https://platform.claude.com/docs/en/api/overview) (`Authorization: Bearer` first), [keys](https://platform.claude.com/docs/en/manage-claude/api-keys) (how they begin; a key for the whole organization), [list models](https://platform.claude.com/docs/en/api/models/list) (window, output, efforts and thinking types per model; no prices), [errors](https://platform.claude.com/docs/en/api/errors), [versions](https://platform.claude.com/docs/en/api/versioning) (`2026-10-21` removes `temperature`, `top_p` and `top_k`), [streaming](https://platform.claude.com/docs/en/build-with-claude/streaming), [thinking with tools](https://platform.claude.com/docs/en/build-with-claude/thinking/reference/tool-use), [effort](https://platform.claude.com/docs/en/build-with-claude/effort), [caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching), [prices](https://platform.claude.com/docs/en/about-claude/pricing), [spend caps](https://platform.claude.com/docs/en/api/rate-limits), [retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention).
- **OpenAI:** [list models](https://developers.openai.com/api/reference/resources/models/methods/list) (ids only), [models](https://developers.openai.com/api/docs/models), [prices](https://developers.openai.com/api/docs/pricing), [error codes](https://developers.openai.com/api/docs/guides/error-codes), [caching](https://developers.openai.com/api/docs/guides/prompt-caching), [your data](https://developers.openai.com/api/docs/guides/your-data), [spend limits](https://developers.openai.com/api/docs/guides/production-best-practices).
- **Google:** [the OpenAI-compatible API](https://aistudio.google.com/docs/openai) ("still in beta"), [models](https://aistudio.google.com/api-reference/models), [prices](https://aistudio.google.com/docs/pricing), [terms](https://aistudio.google.com/docs/terms), [errors](https://aistudio.google.com/docs/api-errors), [thought signatures](https://aistudio.google.com/docs/thought-signatures?generate-content=true), and where the compatible form carries them, on [Google Cloud's page](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/thinking/thought-signatures).
- **xAI:** [models](https://docs.grok.com/developers/rest-api-reference/inference/models) (window, efforts and prices, in cents for 100 million tokens), [Responses](https://docs.grok.com/docs/api-reference), [errors](https://docs.grok.com/developers/debugging.md), [security](https://docs.grok.com/developers/faq/security.md). docs.x.ai sends readers to docs.grok.com. No page says when `api.x.ai` ends.
- **OpenRouter:** [calls](https://openrouter.ai/docs/api-reference/overview), [the current key](https://openrouter.ai/docs/api-reference/api-keys/get-current-api-key), [models](https://openrouter.ai/docs/guides/overview/models), [choice of host](https://openrouter.ai/docs/guides/routing/provider-selection), [reasoning](https://openrouter.ai/docs/use-cases/reasoning-tokens), [errors](https://openrouter.ai/docs/api-reference/errors), [what it keeps](https://openrouter.ai/docs/guides/privacy/data-collection).
- **Not found in any page:** the exact body of a wrong key's answer at xAI, whether a restricted OpenAI key may list models, how Google's, xAI's and OpenAI's keys begin, and a way to tell from outside whether a Google key's project has billing. The release check looks at the first two.

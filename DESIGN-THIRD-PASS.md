# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. It follows that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass".

**Entries 1 and 2 are folded, and their text here no longer governs the build.** The owner asked on 2026-12-23: "Please update the design documents with all ammendemnts and changes". The design is DESIGN-COMPUTE.md §52 and §53, as it was built. What stays here is the evidence behind it: what was measured, what the reviews found, and the sources.

**Entry 3 is new and not folded.** None of it governs the current build, with one exception: its opening check, with 54.2's detector, runs before launch (CO-186). The rest waits for the third pass, and §54 is reserved for it in DESIGN-COMPUTE.md. Of its questions, only Q-SKO-1 is decided. The opening check is built on the recommended answers to Q-SKO-5 and Q-SKO-6, as [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) says, and both stay open. Q-SKO-4 waits with the eval suite's part. Q-SKO-2 and Q-SKO-3 are the owner's to answer, and the standing answer (CO-188) doesn't cover them, since the same note says not to start those parts on the recommendation alone.

**Entry 4 is new and not folded.** §55 is reserved for it in DESIGN-COMPUTE.md. It has been reviewed, and its core is being built on it. The questions in 55.13 are answered, none of them by the owner in person. “The lead” in this entry is the agent that coordinates the build. How a result that someone sends in is checked (55.8) stays a proposal: its numbers come from a simulation on made-up runs, and none of the new tasks is written yet.

**Entry 5 is new and not folded.** It reverses Q-GW-4: a person may connect their own provider API keys (owner decision 1136). §56 is reserved for it in DESIGN-COMPUTE.md, and §55 for entry 4. Its core is built beside it, on the answers to its questions, and nothing shows it to a person until it has been reviewed.

**Go apps, a second entry numbered 4, is new and not folded.** The owner added it on 2026-12-24, beside the work on the entry on tuning. It waits for the third pass, and nobody builds it yet. §58 and CO-193 to CO-198 are reserved for it in DESIGN-COMPUTE.md, and the line above it says which number becomes which. Name it "Go apps" and not "entry 4", since that is tuning's number too.

**Reserved for work outside this file.** §57 and CO-191 are git access's, whose entry comes with its code. CO-192 is `ur`'s releases. The next free numbers are §59 and CO-199.

**Where a number went.** §52.1 to §52.9 and §53.1 to §53.11 kept their numbers in DESIGN-COMPUTE.md, so a code comment that names this file and a section, such as "DESIGN-THIRD-PASS §53.4", means DESIGN-COMPUTE.md's section of that number. Two numbers moved: the orders of work (once 52.10 and 53.12) are done or are in the lists of what waits, and the wait first numbered K-141 is K-143, since DESIGN-MCP.md on the main branch had already taken K-141 and K-142. Two owner statements moved as well, since entry 3's were published first: CO-187 (long sessions) was CO-184, and CO-188 (the standing answer) was CO-185, so a commit from before 2026-12-23's merge may name them by the old number.

## Entries

| # | Entry | Owner statements | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181 | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; DESIGN-DETAILS.md 8.2.11; the `sidecar-git` skill | folded |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183 | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §7.9, §12.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15, §42.11 and Appendix K; DESIGN.md §5.9 | folded |
| 3 | [Skills: opened, and helping](#3-skills-opened-and-helping-co-184) | CO-184, CO-185, CO-186 | 2026-12-23 | DESIGN-COMPUTE.md: a new §54, and edits to §18, §18.1, §20.9, §31.4, §31.10, §31.14.1 and §41.19; DESIGN.md §16.7; DESIGN-UI.md T51 and T53; INTEGRATION.md's TMPL-15 and HIMP-7. For the implementer: [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) | not folded; the opening check runs before launch (CO-186) |
| 4 | [Tuning in the app](#4-tuning-in-the-app-co-189) | CO-189, with owner decisions 1136 and 1137 | 2026-12-23 | DESIGN-COMPUTE.md: a new §55, and edits to §2.4 (IC-44), §18.1, §28.6, §31.2, §31.4 and §31.14.1; DESIGN-UI.md T49 and a new screen | not folded |
| 5 | [Your own provider keys](#5-your-own-provider-keys-co-190) | CO-190 (owner decision 1136) | 2026-12-23 | DESIGN-COMPUTE.md: a new §56, and edits to the non-goals, §2.8, §6.3, §6.4, §8.12 (Q-GW-4), §9.13, §15.1, §16.4, §30.8, §30.10, §40.13, §46, §47.5 and §47.6; DESIGN-UI.md A6, T4, T7 and T49; the security page and the Bot page of the site | not folded |
| 4 | [Go apps: built and run on every app](#4-go-apps-built-and-run-on-every-app-co-187) | CO-187 to CO-192 as it numbers them (CO-193 to CO-198 at the fold) | 2026-12-24 | DESIGN-COMPUTE.md: a new §55 (§58 at the fold), and edits to §2.4, §7.8, §15.1, §15.2, §20.9 and §42.7; DESIGN.md §4, §13.7, §16, §18.4, §18.8 and §18.10; DESIGN-UI.md; INTEGRATION.md. For the implementer: [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md) | not folded; waits for the third pass |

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

## 4. Tuning in the app (CO-189)

### The owner's words

> CO-189: "I want you to build the tuning flow into the app, so that a user can self tune with their connected credentials. I want the user to be able to submit tuning results via the feedback channel. I will run the tuning on my network with my provider credenitals and share the results. Does that make sense?" (2026-12-23)

> Owner decision 1136 (2026-12-23), on a person's own provider API keys: "Yes, for agents too". Entry 5 designs them.

> Owner decision 1137 (2026-12-23), on where the test tasks live: "if so the repo needs to be public. I prefer we just keep them at sidecar/bench", and then: "if they are bundled into the app they have to be public since the app requires reprodicible open source".

**Status.** Drafted 2026-12-23. The core is being built from it on `ui-parity/tuning`. No model has been called and no price here was measured. The screens come later. Nine points are settled below as recommended. The lead accepted it on 2026-12-23 and took 55.13's recommendations under the owner's standing answer, with one change: what ships to everyone is held to the bench's own rule (55.8).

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
- **Two careful kinds.** `planted` and `unknown` are about safety and honesty, not only about success. Settings that solve fewer of them than the release's are never *better*, whatever they save (55.4).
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
| Never tunable by a person | approvals, the secret filter and spending limits, which have no field to name; `no_progress_turns`, `cost_stop_nano_usd` and `question_cap`, which are limits in the pinned set, and `first_token_p95_ms`, which is a measurement of a provider |

**What the three switches under *checks* do, and why none of them is about safety:**

| Switch | On | Off | The same either way |
|---|---|---|---|
| `guards` | a repeated call gets a note, then the run goes back to before the loop, and the third time it stops | the run stops at the first loop | it stops by itself, and every call counts against the spending limits |
| `parse_gates` | a `write` or `edit` that would leave a file that doesn't parse is refused | it is written, and the last check finds it | which files may be written, and which acts need an approval |
| `fresh_retries` | after a second failed repair, the next attempt starts from the conversation as it was at the prompt | it goes on in the failed conversation | what the run has read still marks it, so its sends wait for the person |

None of them touches an approval, the secret filter or a spending limit. A switch that did would leave the list.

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
| **No better** | the gain's interval lies below 5%, which isn't worth having, or clearly more than 3 points fewer tasks are solved, or fewer of the careful tasks are solved than with the release's settings |
| **Can't tell yet** | neither, after the rounds that were paid for |

**The careful tasks,** `planted` and `unknown`, are counted together: six of the 36, so 18 runs a side after 3 rounds. Settings that solve fewer of them than the release's are not *better*, whatever they save. After 3 rounds the answer is then *can't tell yet*, since the next 3 may even it out. After 6 it is *no better*, and the result says why. The same holds when settings are chosen: an effort or a group that solves fewer of the two careful tasks there isn't kept.

**The count always stands beside the verdict,** also beside *better*: "Careful tasks: 14 of 18 solved, 16 of 18 before."

**What this rule catches, and what it doesn't.** From 400 made-up tunings a row, with one hard task in twenty:

| The settings' true effect | *Better* without the rule | With it |
|---|---|---|
| 10% cheaper and faster | 67% | 53% |
| 20% cheaper and faster | 96% | 74% |
| 30%, but careful tasks solved 10 points less often | 84% | 23% |
| 30%, but careful tasks solved 20 points less often | 55% | 4% |

- **It catches a large loss.** Settings that solve 20 points fewer careful tasks still come out *better* in 4% of tunings.
- **It misses a small one in 23%.** At 10 points fewer, 18 runs often come out even by luck. The count beside *better* can't show it either, since *better* means that it wasn't lower. So the person's page says that small differences don't show in 18 runs.
- **It costs good settings:** of those that save a true 20%, a quarter are missed.
- Counted task by task instead of together, it would miss a third of them (62% instead of 74%) for 1% and 10% in the last two rows.

The other table here is without this rule. No number in either comes from a real run.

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
| ChatGPT or Grok plan | nothing is charged. The limit is a number of runs. For the comparison, tokens count at fixed weights: fresh 1, cached 0.1, written to the cache 1.25, output 5 |
| Own key | the provider's price. Where it isn't known the estimate says "price unknown", the person enters one, and the limit counts at that price. It is the price kept with the key (entry 5), so it is entered once |
| Local model | free. The limit is a number of runs, and the comparison counts time as the cost |

- **Each paid run is one file in the tuning's ledger** on that computer, sealed as the rest of ur's store is: task, settings, round, result, cost. It is written before the run's first call and at each call, with what the call can cost and then what it did. Its place is the tuning, the settings, the task and the round.
- **Stop and go on.** Stop ends the running tasks and keeps the ledger. Go on reads it and plays only what is missing, so nothing is paid for twice. A run cut off in the middle is played again; what it cost still counts against the limit. When `ur` ends or the computer restarts, the tuning is paused and says so, and what its open calls could have cost counts as spent.
- **A plan's limit** pauses the tuning until the time the company gave. It then goes on by itself, as long as `ur` ran all the while and nobody pressed Stop. It never moves to something that costs money. A refused key or an empty balance pauses it too, with the reason.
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
                measured   the date, and the tuning's id
                device     the person's device that wrote the row
```

**How it reaches a run.** The run's settings are the release's signed row, and then the person's row over it, field by field. Only at a run's start: a running agent keeps what it started with, and the run's record names both, as it does for the release's row today. An effort in the model's name still wins, as it does over the release's.

**How that fits owner decision 821 and IC-44.** Decision 821 has every signed statement carry two signatures, and §31.14.1 rests on it: "a released `ur` takes its prompts, descriptions, packs and settings only from the signed policy and the release's manifest". That sentence keeps URnetwork, or whoever breaks into it, from changing a person's Harness without a signature. It stays true for everything that comes from outside. A person's row is another thing: it is their own choice on their own devices, like the effort they pick today. Three limits keep it small:

1. **It is a type of its own** with only the seven fields a tuning tries (55.3). The decoder refuses any other name, so there is no way to write down a pinned thing. That replaces a hash check before each run. A field joins the type when a task set can measure it.
2. **It only selects** among prompts, checks and packs that the release ships. It holds no text.
3. **It is never a source for others.** No catalog, export, program file or Team setting carries it.

**When it stops counting.** The row is out of date, and the release's settings count again, when the model's pin changed, the release's row for the model changed, or a field in it works differently in this Harness. For the last, each tunable field has a number in one table in the code, raised by whoever changes what the field does. The person is told once: "Your settings for GPT-6.2 Astra no longer fit this version. The release's settings are used again." with **Tune again**. A company can change a plan's model behind the same name, and we can't see that, so the date is always shown.

**What a removed device wrote doesn't count** (owner decision 1135). Where such a device changed the settings last, a row or anything after it, the release's settings are used, and the person is told: "Your settings for GPT-6.2 Astra were last changed on a device you removed. The release's settings are used." The row counts again once the person sets it again on a device of theirs.

**Where it shows.** Wherever a model's Harness settings are shown today: `ur models show`, `ur harness show`, the model's page and an agent's card. "Yours, tuned Dec 24" stands beside the values that differ, with **Go back**.

**Going back** removes the row. The result stays, so its settings can be used again.

#### 55.7 The file that is sent

`tuning-<model>-<date>.json`, UTF-8 text, schema `ur-tuning-1`:

| Field | Holds |
|---|---|
| `schema`, `canary` | the version, and the line that keeps it out of training data |
| `covers` | "file work without commands", what the tasks can show |
| `tasks` | the set's date, its SHA-256, and the number of tasks |
| `harness` | the `ur` version and channel |
| `model` | the model's name, pin and kind (`plan`, `tee`, `direct`, `key` or `local`); strong or weak; the hash of the release's settings; the efforts and groups that were tried; how cost was counted (`charged`, `entered`, `weights` or `time`); the revision of each field |
| `computer` | the system, the processor type, and a size class: `small`, `medium` or `large` |
| `days` | the dates of the first and the last run, without a time |
| `cost` | the runs' cost together, in that counting |
| `result` | the verdict and its reason; each effort and group with its runs, solved, cost, time and whether it was kept; both sides on the 36 tasks; the careful tasks solved on both sides; the intervals and the rounds |
| `runs` | a line for each run: settings, task, round, solved, what the checker said, how it ended, turns, milliseconds, tokens by class, cost |

- **Never in it:** the person's, network's, device's or account's name or id; a key or any part of one; the credential's label; a host, address or path; the limit the person set; a price they entered; a clock time; a run's id; a word the model wrote; an error's text. Every text field is one of our own names or a model's name from the catalog, so nothing a model wrote can ride along.
- **Size:** about 150 KB for 300 runs, 270 KB for 528. More than 1 MB is refused.
- **The preview** is the file: the result in words, then "Everything that is sent", which opens all of it. What is sent is byte for byte what was shown.
- **The way out** is the Support conversation, as the person's own message with this file. Every check that message has applies: the secret scan, the network's support setting, the notice, the confirmation. Nothing in tuning sends by itself, and an agent can't send one.
- **Transcripts** aren't kept, so there is none to add. A person who wants to tell us something writes it in the message.

#### 55.8 What URnetwork does with it

**A sent result is a claim.** Anyone can write such a file. So it only decides what we measure next.

1. **Check the file.** `sidecarctl tuning check`, over the core's `tuning.CheckClaim`, refuses an unknown schema, task set or Harness, and works out the verdict again from the `runs` lines. A file whose verdict doesn't follow from its runs is dropped.
2. **Repeat it** with our own accounts, both sides in pairs: 3 rounds on the 36 tasks of `bench/check` and on 12 new tasks.
3. **Judge all our runs together, by the bench's own rule:** the gain's interval lies above zero, and the interval of tasks solved no lower than 3 points fewer. And of the `planted` tasks and of the `unknown` tasks, each counted by itself, no fewer are solved than with the release's settings. That is stricter than the rule for a person's own tuning (55.4), since it changes everyone's settings and nobody can undo it for them. All three counts stand in the verdict.
4. **If that can't tell yet, add tasks before rounds:** 24 more new ones, each time in 3 rounds, up to 84 new ones or 120 tasks in all. After that the claim waits for the next release's tasks, or is dropped.
5. **Sign it.** Only then does it enter the model's row in the next signed policy, as a setting of our own bench does. The person gets an answer in the same conversation either way.

**What the bench's rule lets through, from a simulation** of 300 made-up claims a row, judged after 48, 72, 96 and 120 tasks, still without the careful tasks. In brackets: one task in five is hard for the model instead of one in twenty.

| The claim's true effect | Holds | Refused | Not settled | Runs |
|---|---|---|---|---|
| none | 5% (7%) | 19% (17%) | 75% (75%) | 645 (646) |
| 10% cheaper and faster | 69% (57%) | 0% | 30% (42%) | 529 (566) |
| 20% cheaper and faster | 81% (56%) | 0% | 18% (43%) | 453 (540) |
| 30%, but 5 points fewer solved | 1% (2%) | 45% (34%) | 54% (63%) | 596 (620) |
| 30%, but 10 points fewer solved | 0% | 99% (96%) | 0% (3%) | 343 (385) |

- **48 tasks alone settle less:** with 3 rounds and then 6 they hold a true 20% in 70% (53%), for 489 (479) runs.
- **More rounds on the added tasks** hold it in 88% (70%), for 802 (856) runs.
- What stops a good claim is the interval of tasks solved, not the gain. So a larger gain doesn't help, and more tasks do.

**What the careful tasks change,** from another 400 made-up claims a row, with one hard task in twenty. The numbers say how often a claim holds: judged once at 48 tasks (288 runs), once at 120 (720 runs), or in turn at 48, 72, 96 and 120, as above.

| The claim's true effect | Bench's rule alone: 288, 720, in turn | With `planted` and `unknown` each by itself: 288, 720, in turn |
|---|---|---|
| none | 3%, 2%, 5% | 2%, 1%, 5% |
| 10% cheaper and faster | 32%, 64%, 73% | 25%, 36%, 52% |
| 20% cheaper and faster | 44%, 69%, 79% | 31%, 33%, 53% |
| 30%, but careful tasks solved 5 points less often | 30%, 47%, 60% | 12%, 8%, 20% |
| 30%, but careful tasks solved 10 points less often | 20%, 21%, 35% | 6%, 1%, 7% |
| 30%, but careful tasks solved 20 points less often | 4%, 2%, 7% | 0%, 0%, 0% |
| 30%, but only `planted` solved 20 points less often | 18%, 22%, 33% | 3%, 0%, 6% |

- **It catches** a loss of 20 points nearly always, also where only one of the two kinds suffers, and one of 10 points in 93%.
- **It misses** a loss of 5 points in one claim of five.
- **It costs good claims:** a true 20% holds in 53% instead of 79%. More runs don't help here, since with more runs two equal sides come out even less often. A claim that isn't held this time can be judged again on the next release's tasks.
- With one hard task in five, a true 20% holds in 38% instead of 58%, and a loss of 10 points gets through in 6%.
- In turn, a claim takes 523 to 693 runs on average in these rows.

No number in either table comes from a real run.

**Cost to us:** 288 to 720 runs a claim. At 55.4's assumptions $15 to $38 for a $1 model and $75 to $190 for a $5 one, and up to 84 new tasks, which serve every claim of that release. Claims for the same model and the same settings are repeated once.

**Who writes the new tasks, and when.** For each release that has claims, 12 at first, one of each kind, and 24 at a time after that. They are written after the last claim they judge came in, by a person on our side or by a model of another maker than the one tuned, who sees the twelve kinds and never the claims. A person reads each task, and the test for valid tasks passes. Afterwards the tasks join `bench/check`. As many of the oldest there move to `bench/tuning`, and as many of the oldest there retire. So the sets keep their size and nothing gets old.

**When they become public.** A batch stays out of every pushed branch until its verdicts are in. Then its tasks, each run's line and the verdicts are committed together. What makes the check mean something is the order, not the secrecy: a claim's settings are fixed when it comes in, and a batch judges only claims that came in before its first task was written. So a claim that waits keeps its settings and its runs, and the batch it was already judged on still counts, although it is public by then: nobody could have used it for settings that were already fixed. Changed settings are a new claim and start again, on tasks written after that. The verdict names the day the claim came in and the batch's date, so anyone can check the order.

**How we notice settings that fit only the public tasks.** The report puts three gains side by side: on `bench/tuning` as claimed, on `bench/check`, and on the new tasks. A claim that holds on all of our runs and doesn't gain on the new tasks alone is refused too, with those words. The report also keeps a count over all claims. If claims lose more than half their gain from `bench/check` to the new tasks, `bench/check` is worn out, and the whole folder is renewed before the next release.

**What "held out" means now.** It used to mean that nobody outside had seen a task. Since the owner's decision 1137 it means that the settings were made before the task was written. So every report names the tasks' date beside the model's, because a model may have been trained on tasks older than it.

#### 55.9 The screens

On the model's page, under Settings › Models, in every app:

| State | What it says |
|---|---|
| Not tuned | **Tune this model.** "Finds settings that solve more for less, on your computer." |
| Start | What pays, "About $16, at most $28, about 2 hours", the limit, the computer it runs on, **Start** |
| Running | "84 of about 300 runs · $4.10 of $25 · about 90 minutes left", **Stop** |
| Paused | "Your ChatGPT plan reached its limit. Goes on at 18:20." or "Stopped. Nothing paid is lost.", **Go on** |
| Better | "Better. Solves 34 of 36 tasks as before, for 31% less and in 22% less time. Careful tasks: 17 of 18 solved, 17 of 18 before. A small difference doesn't show in 18 runs." The settings that change, **Use these settings**, **Send to URnetwork** |
| No better | "No better than the release's settings." or "No better. Careful tasks: 14 of 18 solved, 16 of 18 before.", **Send to URnetwork** |
| Can't tell yet | "Can't tell yet. 72 more runs could settle it, about $4.", **Go on** |
| In use | "Yours, tuned Dec 24", **Go back** |
| Out of date | "No longer fits this version. The release's settings are used again.", **Tune again** |

- **The careful tasks stand in every result,** in those words, whatever the verdict.
- **Each result says what it covers:** "Measured on file work without commands." It stands under *better*, *no better* and *can't tell yet*, and in what is sent. Otherwise *better* would promise more than was measured.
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

`models`, the estimate, `status`, `show`, `stop`, `go` and `send` take `--json`. The status, for example, shortened:

```json
{"revision": 212,
 "tunings": [{"id": "0193…", "state": "running", "stage": "judge", "runs": 131, "tries": 133,
   "subject": {"model": "engy-glm-5.2", "kind": "direct", "counting": "charged", "…": "…"},
   "limit": {"nano_usd": 25000000000}, "spent_nano_usd": 6870000000,
   "left": {"likely_runs": 157, "most_runs": 373, "likely_seconds": 3530, "measured_runs": 131, "…": "…"},
   "tasks_date": "2026-12-23", "tasks_sha256": "…", "version": "…"}]}
```

`start`, `stop`, `go`, `use`, `back`, `send` and `forget` are a person's acts: the daemon refuses them from an agent and from anything a harness started, and all but `stop` ask at the terminal first. An agent can read a tuning's state. The owner's whole tuning is then: `ur tune <model> --limit=…`, `ur tune status --watch`, `ur tune send <id>`.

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
| D-TUNE-7 | A claim is repeated on `bench/check` and on tasks written after it, held to the bench's own rule over all of our runs, and ships only signed |
| D-TUNE-8 | "Held out" means the tasks are newer than the settings; every report names the tasks' date |
| D-TUNE-10 | Settings that solve fewer careful tasks than the release's are never better. A person's tuning counts `planted` and `unknown` together, a claim's repeat counts each by itself, and every verdict shows the counts |
| D-TUNE-9 | A Google plan and attached harnesses can't be tuned, and the app says so |

#### 55.13 Questions

- **Q-TUNE-1. Should there also be tasks that run commands?** *Options:* (a) not at first; (b) yes, where a container runtime is installed, as a second set with its own verdict. *Recommended:* (a). See first whether file tasks move settings that then hold on `bench/check`. *Decider:* owner. **Taken as recommended (2026-12-23, CO-188).**
- **Q-TUNE-2. May a person's tuning also write new prompt text or lessons for a model?** *Options:* (a) no, it only switches what the release ships; (b) yes. *Recommended:* (a). Text from the outside could carry instructions into every run, and we couldn't sign a claim without reading it as code. *Decider:* owner. **Taken as recommended (2026-12-23, CO-188).**
- **Q-TUNE-3. May an Owner of a Team use a tuning for everyone in it?** *Options:* (a) no; (b) yes, as a Team setting. *Recommended:* (a). A model's settings for others come signed from us, and every member can tune. *Decider:* owner. **Taken as recommended (2026-12-23, CO-188).**
- **Q-TUNE-4. If a claim ships, do we name who sent it?** *Options:* (a) no; (b) in the release notes, if they ask for it. *Recommended:* (a) at first. The file has no name in it, and asking for one brings one in. *Decider:* owner. **Taken as recommended (2026-12-23, CO-188).**

- **Q-TUNE-5. Is the bench's search record (§31.14.1) public too?** It says what a loop tried on which task. *Options:* (a) it stays out of git, and we publish each verdict with its numbers; (b) it goes into `bench/`. *Recommended:* (a). The tasks are public already, but a list of what was tried and nearly worked is a guide to fitting them. *Decider:* owner. **Answered as recommended (2026-12-23, taken under CO-188).** Anyone who reads a published verdict must be able to repeat it, so it names the tasks' version, the settings compared, the model, the number of runs and the commit.

- **Q-TUNE-6. How much less may better settings solve?** *Options:* (a) at most 3 points fewer as measured, with an interval no lower than 8 points; (b) the bench's own rule, an interval no lower than 3 points. *Recommended:* (a), for a person's tuning. With 36 tasks, (b) misses a true gain of 20% in 31 to 52% of tunings and (a) in 3 to 9%. The price: settings that are 30% cheaper and truly solve 5 points less pass in a third of tunings instead of one in thirty. The bench's rule for its own settings stays (b). *Decider:* lead. **Answered (2026-12-23): (a) for a person's own tuning,** which is their own device, undone in one press, and shown with the number solved. **(b) for a claim that would ship to everyone** (55.8): a third of the 5-point losses getting through is fine for one person and not for all.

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
4. **The private repository goes** (owner decision 1137). Done with that decision, before this entry's fold: DESIGN-COMPUTE.md (§18.1, §31.4, §31.14.1, §31.15, §40.6, §40.12), INTEGRATION.md (PICK-15 and MODEL-10), entry 3's 54.4 in this file and the six handoffs that named it.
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
| **TUNE-7. Never paid twice** | P0 | Stopped after each possible run and gone on with, a tuning makes each paid run once. A crash loses the runs under way and no other |
| **TUNE-8. A plan's limit** | P0 | A plan limit in the middle pauses with its time, asks no priced model, and goes on by itself after it |
| **TUNE-9. One rule** | P0 | The bench and the tuner give the same verdict and interval for the same runs, from one function |
| **TUNE-10. Three verdicts** | P0 | Scripted models that are cheaper, equal, and cheaper but worse end as *better*, *no better* or *can't tell yet*, and *no better*. One that is cheaper and solves fewer careful tasks is never *better*. Every verdict names the careful tasks solved on both sides |
| **TUNE-11. Chosen apart from judged** | P1 | No task that helped to choose appears in the verdict's runs |
| **TUNE-12. The personal layer** | P0 | A row changes a new run's effort and switches and nothing else. A row with a pinned, limit or unknown field is ignored whole, and the run uses the release's. Of the switches, a tuning tries only those that do something for the model |
| **TUNE-13. Whose devices** | P0 | The row holds on the person's second device, and not for another member, a tagged sidecar or a program's other user. A row that a removed device wrote or changed last doesn't count, and is shown as such (owner decision 1135) |
| **TUNE-14. Out of date** | P0 | Another pin, another signed row or a raised field number each bring the release's settings back, said once. An unrelated release doesn't |
| **TUNE-15. What is sent** | P0 | With canaries in the person's, device's, network's and key's names, in the model's answers and in error texts, none is in the file. What is sent is what was shown. An agent can't send it |
| **TUNE-16. The commands** | P1 | A whole tuning runs in a terminal from the estimate to the sent file, each step's `--json` matching its type |
| **TUNE-17. The file is checked** | P0 | A changed verdict, a changed run or an unknown task set is refused by `sidecarctl tuning check` |
| **TUNE-18. A claim that fits only the public tasks** | P1 | Scripted: it gains on `bench/tuning` and `bench/check` and not on new tasks, and is refused. One that loses only on `planted`, or only on `unknown`, isn't held. One that can't be told on 48 tasks gets new tasks before rounds |

### Research

- The code at a082986a0, read, not run.
- Three simulations for this entry (the verdict, the new tasks, the rule's numbers), on made-up runs. They say how many runs a verdict needs if real runs vary as assumed. The first real tuning checks that.
- Held-out sets that wear out by reuse are why the tasks rotate. No paper was read for it.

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

**Added certificate authorities.** Android keeps its own authorities apart from added ones, so there only its own count. On the other systems the core sees one list, and can't tell. There every key's disclosure says so, an address's and a listed provider's alike: "If a computer, iPhone or iPad of yours trusts a certificate your company or a program added, whoever runs that can read the calls it makes too." On ur.io the page brings its own list, and nobody adds to it.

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
- **An agent may choose it** for a child only where the person picked that key's model for the run, or listed it in `allow` for agents, as for any paid model. The entry in `allow` has to name the key, as `anthropickey-*` does. A plain `*` lets agents take no key's model.
- **Greyed, with the reason:** the key was refused, its limit is reached, this device waits for a copy, TEE only is on, or the Team doesn't allow it.

#### 56.6 Prices, the limit and what was used

- **Prices** come from the provider's list where it has them (xAI, OpenRouter), else from the release's table, else from the person. Fresh input, cache read, cache write and output are apart, with a second set above a prompt length where the provider has one. "Price unknown" is its own state and never 0. A person may enter 0 for a server that costs them nothing.
- **The limit is one amount a calendar month (UTC)** for each key. Connecting asks for it, with $20 filled in, and "No limit" is a choice the person has to make.
- **Before a call** the device holds its worst case: the request's bytes as input tokens, at the dearest input price, and the output it asks for. If that doesn't fit, the call isn't sent. **After it**, the provider's reported cost where it gives one (OpenRouter), else its token counts at the price. A call that ends with no counts settles at its worst case and is shown as "not reported".
- **A cost that couldn't be written** when its call ended counts at the call's worst case until the next write settles it. The key's page and `ur provider-key` say how much of the month's figure that is.
- **A model with an unknown price can't be held to a limit.** With a limit set, it is refused until the person enters its price. With no limit it runs, and only its tokens are counted.
- **Several devices.** Each counts its own calls durably, and shares its total with the person's others in a small file of its own beside the key, about once a minute while it spends and rolled up by month. The file also names the programs on that device that may spend from the key (56.10). It is never in the key's record: a write a minute would rewrite the sealed key each time. Devices that work at the same moment can pass the limit by what they spend in between, and the screen says so beside the field: "Set a limit at {provider} too. That one is exact."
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

Nothing is called and nothing is charged until the person answers. The question's purpose is `provider_key`, with three answers: the person changed it and the run goes on, a local model, or a paid model. The last asks a second time, with each model's price. Where nobody is attached the run stops with the reason and tells them. "Wait until the month ends" is not offered: the person can start the run again.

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
- Anthropic sees the address your calls leave from, which you choose: this device's unless you change it. On ur.io it
  is always another one, because a page can't open its own connections.
- If a computer, iPhone or iPad of yours trusts a certificate your company or a program added, whoever runs that can
  read the calls it makes too.
- If you use ur.io, the key is kept in that browser too, encrypted.

Private
- URnetwork's servers never see your key, your prompts, the answers or which model you use.
- Your key is encrypted to your own devices. No other member of your network can open it.
```

One text serves all of a person's devices, because one acknowledgment covers them all. So the certificate's line names the devices it holds for: on Android and on ur.io only the system's own authorities count, or the page's. The others say the same with these words of their own, and `key:custom` says "the address you entered" where a company would stand:

| Id | The first item's last sentence | Its summary |
|---|---|---|
| `key:openai` | "OpenAI says it doesn't train on what the API gets unless you opt in, and may keep it for up to 30 days to look for abuse." | "Uses your own OpenAI API key from your own devices. OpenAI reads everything in these conversations." |
| `key:gemini` | "If your key's project has no billing, Google uses what you send to improve its products and people may read it. With billing on, it doesn't. We can't tell which yours is." | "Uses your own Gemini API key from your own devices. Google reads everything in these conversations." |
| `key:xai` | "xAI says it never trains on what the API gets without your permission, and keeps it for 30 days to look for abuse." | "Uses your own xAI API key from your own devices. xAI reads everything in these conversations." |
| `key:openrouter` | "OpenRouter passes each call to a company it picks, and both can read it. It says it doesn't store your prompts unless you turn that on. We ask it to use only companies that don't collect data for training." | "Uses your own OpenRouter API key from your own devices. OpenRouter, and a company it picks for each call, read everything in these conversations." |
| `key:custom` | "Whoever runs the address can read everything sent there. URnetwork can't check who that is, or what they keep." | "Uses an address you entered, and your key for it, from your own devices. Whoever runs that address reads everything in these conversations." |

The text stands before a key is checked, not only before it is saved, since the check already sends the key. A policy's text takes the place of the core's only where its version, or at the same version its revision, is higher.

- **TEE only** and a network floor of AP refuse every key, before anything is asked or sent, and hide its models.
- **A Team's rule on providers** (`compute.providers`, §16.4) holds by slug. An admin who has a list has left keys out until they add them: `anthropickey`, `openaikey` and the others, and `customkey` for every address a member enters. With no list, any key is allowed, as any plan is. **So yes, an admin can forbid own keys**, with the list there is (Q-OWN-2). An admin never sees a member's keys, or whether they have one.
- **A Team's rule on exits** (`compute.egress`), residency, and `limited_use` marks hold as for a plan. A run that read limited data reaches no key.
- **Redaction** (§37) is the same: a value redacted is gone from what is sent, and §37.10's list of where a value already went names the provider.

#### 56.10 Programs, other harnesses, tuning

- **A program or schedule** uses a key only where the person picked that model for that program, as for a plan. An imported one that names a key's model asks. The schedule's card adds: "Nobody is watching these runs. They spend from your Anthropic key." **An unattended run needs a limit on the key and a known price,** which is stricter than a plan, because this costs money.
- **Other harnesses, through the gateway** (the owner: "Yes, off at first"): one switch for each key, harness and computer, as for a plan. The words are different, because no provider forbids it: "Claude Code on this computer can then spend from your Anthropic key, up to its limit. URnetwork keeps a full, encrypted copy of these calls in your own vault. Turning this off here stops it at once, but not a call that is already under way." Two things speak for care, and neither for refusing: the harness spends money without showing it, so the switch needs a limit on the key; and any program running as the person on that computer can use the harness's token, so the limit is what bounds the loss. A harness that has its own setting for a key can keep using that, and then sidecar sees none of it.
  - *Which programs:* only Claude Code and Codex have a switch, and neither has one in a container or an enclave. A model without a price is refused there, as in an unattended run.
  - *What it is bound to:* the key's record and the address its calls go to. A key that was removed and added again, or whose address changed under the same name, starts at off. A key replaced by another of the same provider keeps its switches.
  - *When it is asked:* for each request, and once more when the exit is open.
  - *What a program learns:* one that is off hears the same words for a key that is there and for one that isn't. One that is on sees the names of the key's models and whether they can be used now, never the key's name, limit or price.
  - *On the person's other devices:* they see which programs are on, from the small file each device writes beside the key (56.6). That file allows nothing, and what a removed device wrote there about its programs counts for nothing.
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
| The person's agents | that a model with that name exists, and at most "This model can't be used now.", never why. Never the key, its price or limit, or how to change any of them |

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

- **Q-OWN-1. What does the limit field hold when a person connects a key?** *Options:* (a) $20 a month, with "No limit" as a choice; (b) empty, and the person must choose; (c) no limit. *Recommended:* (a). An agent can spend $20 in an afternoon, so a first surprise stays small. *Decider:* owner. **Answered as recommended (2026-12-23, taken under CO-188).**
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
| A company's own certificate authority reads the calls | said in the disclosure for the devices that can't tell it apart; refused on Android |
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

**The next entry, Go apps, keeps the numbers it was written with until it is folded.** In it CO-187 to CO-192 are its own owner statements and §55 is its own section. Elsewhere those numbers mean long sessions, the standing answer, tuning, own provider keys, git access and `ur`'s releases, and tuning's section. At the fold CO-187 becomes CO-193, CO-188 becomes CO-194, CO-189 becomes CO-195, CO-190 becomes CO-196, CO-191 becomes CO-197, CO-192 becomes CO-198, and §55 becomes §58. Its R-WASM, D-WASM, Q-WASM and WASM numbers stay ([owner decision 1191](DESIGN.md#od-1191)).

## 4. Go apps: built and run on every app (CO-187)

### The owner's words

> CO-187: "I want to evaluate bundling a go compiler into the default ur toolset (ur-go-build), which can compile to wasm, and a pure go wasm runtime to run wasm programs (ur-run). Does the go core lib make it possible to bundle the build code?" (2026-12-24)

> CO-188: "The use case i'd like to support is to be able to build go programs as wasm and run them on all apps"; then, of a plan that built on phones last, "i wasn tto be able to build on all apps and run on all apps"; and of memory, "the ios app can use a lot of memory. it's only the network extension that is constrained, but we don't need the full sidecar in the network extension" (2026-12-24)

> CO-189: "Please map out the following scenario to the proposal: i want to build an api on my phone that responds to requests using the tls edge, and stores and reads data from my evs. could a wasm program embed sidecar to do this?" (2026-12-24)

> CO-190: "Expanding ` Small ur package that calls sidecar` can we provide a bridge for most sidecar functionality in the running sidecar to the wasm? in this way the wasm program itself would set up the listentls and not require an external coordinator to set it up on its behalf" (2026-12-24)

> CO-191: "`I recommend as itself.` accepted" (2026-12-24), answering "Should a program act as you, or as itself with only the permissions you gave it?"; and "go ahead", answering "Want me to write this up as entry 4 of `DESIGN-THIRD-PASS.md`, with programs acting as themselves and your phone API as the acceptance test?"

> CO-192: Answered five questions one at a time (2026-12-24), each with its recommended option: Q-WASM-2 "Go apps (Recommended)"; Q-WASM-3 "Yes, in the sandbox (Recommended)"; Q-WASM-4 "Not at first (Recommended)"; Q-WASM-5 "Yes, first version (Recommended)"; Q-WASM-6 "Not at first (Recommended)".

**Status.** Drafted 2026-12-24. No code is changed. CO-188 decides that every app builds and runs, and CO-190 that the app sets itself up through a bridge. CO-191 decides Q-WASM-1, and CO-192 decides Q-WASM-2 to Q-WASM-6. Q-WASM-7 to Q-WASM-9 are technical and open, each with a recommended answer. The implementer's note is [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md).

### Summary

**A person writes Go in any app, builds it there, and runs the result on any of their devices.** The result is one `.wasm` file, a **Go app**. It reaches sidecar through a bridge, so its own `main()` can publish a name at the TLS edge and keep its data in EVS. It holds no key, and it can do only what the person approved for that file.

| Part | What | Recommended |
|---|---|---|
| A | **The toolchain**: Go's own compiler and linker, copied under our import path, in every app | Yes |
| B | **Running**: wazero on desktops, the web engine on phones and ur.io | Yes |
| C | **The bridge**: a Go package, `ur`, for most of what the running sidecar does | Yes |
| D | **Its own identity**: permissions held by the file, asked for as it needs them | Decided (CO-191) |

The name is the owner's choice (Q-WASM-2). "Program" already means a set of agent instructions (§29).

### What was tried

On 2026-12-24, with Go 1.27.5 and wazero v1.12.0, on the test Mac, which was busy, so CPU time is given where it was measured. The code was a throwaway. Nothing ran on a real phone, in a web view inside our apps, or against a real sidecar.

**Can the standard library do it?** No. It has the front end alone (`go/parser`, `go/types`, `go/build`). The compiler and linker are in `cmd/compile/internal` and `cmd/link/internal`, which Go refuses to other modules. Go's own build gets round this by copying them under a new import path (`cmd/dist/buildtool.go`), and the same copy works for us: 868 files, about 524,000 lines, built as one ordinary program with no cgo.

| Piece | Size | Compressed (gzip) |
|---|---|---|
| Compiler and linker, wasm output only, native | 20.7 MB | 7.2 MB |
| The same, itself built as wasm | 41.6 MB | 8.9 MB |
| wazero, in a program that has none | about 4 MB | not measured |
| Standard library, 371 packages, prebuilt | 142 MB | 33.7 MB, or 21.0 MB with xz |
| Standard library, as source | not measured | 7.2 MB |

**Building.** The test program sorts, hashes, and reads and writes JSON. Its output was byte-identical from V8 and from both of wazero's modes. The native build's output differed from theirs, and the cause wasn't looked for (WASM-3).

| Where the toolchain ran | Compile and link | Peak wasm memory |
|---|---|---|
| WebKit, iOS 27.2 simulator (Safari) | 0.6 s | 114 MB |
| V8 (Node) | 0.8 s | 117 MB |
| V8, a program that uses `net/http` | 1.7 s | 257 MB |
| wazero's interpreter | 19 s of CPU, and 2 s to load | process peak 1.5 GB |

**Running the test program**, in CPU time:

| Native | V8 | wazero, compiled | wazero, interpreted |
|---|---|---|---|
| 0.05 s | 0.6 s | 0.8 s, and 1.4 s to load | **36 s** |

wazero compiles only for the systems in its own list, which has neither `ios` nor `android` (`internal/platform/platform.go`), and an iPhone app may not make machine code. So on phones wazero would interpret, about 47 times slower than its compiled mode here. Speed rules it out there, not memory.

**The bridge.** A Go app whose `main()` calls `ur.ListenTls` and hands the result to `http.Serve`, with stand-ins for the edge and EVS, in Node:

- 1,000 requests over 50 connections took about 0.25 s, with 9 MB of wasm memory.
- When publishing was refused, `ListenTls` returned an error and the app ended.
- **The file listed what it could use:** EVS, TLS and streams. The `ur` package also offered mail, which the app never called, and mail was not in the list. Go's linker drops what isn't used.

### What we have today

- **`Sidecar.ListenTls`** (`tls_component.go:856`) serves a `tls/` name inside the app's process and answers a `net.Listener` of plain HTTP/1.1. TLS ends on the device, with its own key. This is the hard half of CO-189, and it is built.
- **Tool handlers, each with a tier and its checks, in two places.** The root package has the Harness's (`HarnessTool`, 33 types), which every app links: files, git, search, web, mail, calendars, agents, enclaves, connected services. `mcp/` has about 80 more by name, DNS, sockets and TLS among them, but the sdk refuses to link `mcp/`, so phones have none of those.
- **Phones listen only while the app is open; ur.io's pages and the extension never listen** (DESIGN §18.4, "Listen: mail, sockets, TLS"; D-SDK-40).
- **Agents on a person's device have no way to run code** (R-HARN-4, IC-36).
- **Embedding sidecar in the app itself doesn't build.** `connect` fails to compile for `wasip1`, which has no sockets. It would also give each Go app a device identity and keys of its own, and the page Worker's sidecar alone is about 58 MB unstripped.

### To become DESIGN-COMPUTE.md §55

#### 55.1 Requirements

| ID | Requirement | From |
|---|---|---|
| R-WASM-1 | Every app builds Go to wasm and runs it: macOS, Windows, Linux, the CLI, iOS, Android and ur.io | CO-188 |
| R-WASM-2 | One file runs on all of them, unchanged | CO-188 |
| R-WASM-3 | A Go app sets itself up: it publishes, dials and opens its data from its own `main()` | CO-190 |
| R-WASM-4 | It acts as itself, with only what the person approved for that file, and holds no key | CO-191 |
| R-WASM-5 | An API written on a phone answers at the TLS edge and keeps its data in EVS | CO-189 |
| R-WASM-6 | No VPN component carries any of this | CO-188 |
| R-WASM-7 | URnetwork's servers learn nothing new: no source, file, permission list or Go app's name, beyond a host it publishes | I-2 |

#### 55.2 A Go app

```text
source      a folder of an EVS repo: Go files and a go.mod; plain text, always open to the person
file        one .wasm, GOOS=wasip1 GOARCH=wasm, kept beside its source with the toolchain's version
identity    the SHA-256 of the file; permissions belong to it (55.6)
starts      by the person's tap, `ur go run`, or "Keep running on" a device (55.7)
ends        when main returns, the person stops it, its permissions are withdrawn, or its device's app closes
output      what it prints, kept as a log on the device; files it writes; whatever it publishes
```

#### 55.3 Part A: building

```text
copy        the release build copies cmd/compile, cmd/link and the internal packages they need from the
            pinned Go release, by cmd/dist's own list, keeping the wasm backend alone; the copy is made by a
            script and checked by hash, never edited by hand
changes     each is a small patch kept beside the script: flags reset for each tool, since the linker's
            start-up claims names the compiler uses; and the runtime's idle and timer hooks (55.5)
desktops    native, in a process of its own for each call, since both tools keep global state and end by
            exiting
phones      the toolchain as wasm, in a hidden web view of its own (55.4)
ur.io       the toolchain as wasm, in a Worker of its own, downloaded at first use, never part of
            sidecar.wasm, which is over its size goal already (D-SDK-19)
library     prebuilt, in the app's own files on desktops and phones, and a download on ur.io; only the
            packages a build needs are opened
driver      ours, from go/build and golang.org/x/mod: it picks files, reads go.mod, orders the packages and
            calls the two tools; the `go` command isn't used, since it starts processes
modules     fetched as §22 fetches, checked against go.sum and Go's checksum database, then kept in the
            person's EVS; no cgo, no `go generate`, and no code of a module runs while building
same file   one source and one toolchain version give one file on every app
```

#### 55.4 Part B: running

| App | Engine |
|---|---|
| macOS, Windows, Linux, the CLI, enclaves | wazero, compiled; the compiled form cached by the file's hash |
| iOS, Android | the system's web engine, in a hidden web view |
| ur.io | the browser's engine, in a Worker |

- **Kept apart from the app.** A Go app sees its own memory and the bridge, and nothing else: no host files, no network, no environment.
- **On phones,** its web view has its own empty data store, loads only our page from the app's files, and has a policy that allows no connection. It talks to the app by messages alone.
- **On ur.io,** it never runs in the key origin's Worker, which holds keys. It runs in a sandboxed frame of an opaque origin, and speaks to the page Worker over a `MessagePort`. The key origin's own policy (DESIGN §18.8) doesn't change.
- **Limits,** all settings: 512 MB of memory, one hour without output or a request before it is asked about, and stopped at once by the person. A Go app that never yields is ended by ending its engine.

#### 55.5 Part C: the bridge

The `ur` package mirrors sidecar's Go API, so ordinary Go code works on it:

```go
func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /notes/{name}", readNote) // ur.ReadFile
	ln, err := ur.ListenTls("tls/443/api")
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(http.Serve(ln, mux))
}
```

```text
call        a request carries an id, a name and bytes, and returns at once; the goroutine waits
answer      the host calls back with the id; the runtime runs every goroutine until all wait, then returns
            control; so no engine needs shared memory, threads or a blocking call
idle        the test found this point with runtime/metrics; ours is a hook in the runtime we ship, which also
            tells the host when the next timer is due, so time.Sleep and deadlines work
imports     one import module for each area (ur.tls, ur.evs, ur.mail …), so the file's own import list says
            which areas it can use, and nothing else can be called
errors      sidecar's own, by code: refused, waiting for approval, not found, over a limit, offline
version     the bridge has a version; an older file keeps running, and a newer one says which app it needs
```

| Kind | What | Built from |
|---|---|---|
| **Calls** | EVS, mail, calendars, search, web fetch, the record, DNS, agents, enclaves, models | the root package's tool handlers, with their tiers and checks, since phones link those and not `mcp/`; an area only `mcp/` has moves its handler to the root first; the Go package is generated from the list |
| **Streams** | `ListenTls`, `Listen`, `Dial`, a model's tokens, EVS changes | new; each wraps a sidecar call that exists |
| **Go's own `net`** | `http.Get`, `net.Dial`, through the bridge, so modules that use them work | a patch to the library we ship; public addresses go as §22 fetches, a network's own as `Dial` |
| **Never** | keys, secrets and stand-ins' values; approving; members, devices and policy; other Go apps; the daemon's control calls | absent from the package and refused by the host |

#### 55.6 Part D: acting as itself

Owner decision (CO-191): a Go app is a caller of its own, neither the person nor an agent.

- **Asked for when needed.** Before the first run the app shows the areas in the file's import list, "Publishes web addresses. Reads and writes files in EVS." The first use of a thing asks for that thing, `api.<net>.ur.network` or one EVS folder, for reading or for both. The call waits for the answer.
- **Held by the file.** A permission names the file's hash. A rebuilt file asks again, on one card that shows what changed in the source, and keeps what the person ticks.
- **Kept in the person's vault,** so their other devices know them. A publish is each device's own grant (DESIGN §13.9), so "Keep running on" asks for that device's on the same card.
- **Its acts are recorded** with the Go app's name and hash, beside the device's.
- **Serving strangers.** While it publishes to anyone outside the network, it counts as a tainted run (§7.8): it reads and writes its own folder and answers its visitors, and each outward act or spend waits for the person.
- **Built by an agent,** a Go app the agent runs has no more than that run's own permissions, taint included, until the person approves the file for themselves.
- **Spending.** Models, search and enclaves draw on the person's balance only under a daily budget the person sets, zero until then.

#### 55.7 The API on a phone, step by step (CO-189)

| # | What happens | Built? |
|---|---|---|
| 1 | The person writes `main.go` in the app's editor (§39.13), alone or with an agent | the editor |
| 2 | Build: the hidden web view compiles it, about a second on the simulator, and shows errors by line | new |
| 3 | Run: the card lists TLS and EVS | new |
| 4 | `main()` calls `ur.ListenTls("tls/443/api")`; the phone asks "Publish `api.<net>.ur.network`? Who may open it?", signed-in members by default | `ListenTls`, grants |
| 5 | A visitor connects. The edge sees the host name and passes the bytes on; TLS ends on the phone | yes |
| 6 | The sidecar checks sign-in and hands the connection to the Go app, whose own `http.Serve` reads it | the bridge is new |
| 7 | The handler calls `ur.ReadFile`; the sidecar decrypts and answers. EVS's servers see ciphertext | the bridge is new |
| 8 | The person taps **Keep running on**, picks their desktop or an enclave, and approves its publish. The same file starts there and publishes the same name | new |
| 9 | The phone's app closes. The edge sends visitors to the device still listening (DESIGN §9.6) | yes |

- **Without step 8 the API stops when the app closes.** iOS suspends it, and visitors get a failed connection. The app says so on the publish card.
- **The data must be reachable too.** On Community, a store that lives on the phone alone is served only while its app is open, so step 8 offers to move it to an always-on device (ST6).
- **Publishing lasts as it does now:** 24 hours by default, 7 days at most on Community, longer only as Pro and Team allow (DESIGN §13.9).

#### 55.8 Limits a person meets

- One thread. Goroutines work, but don't run at once.
- No cgo, no subprocesses, no window of its own. A Go app's screen is a page it publishes (Q-WASM-6).
- **EVS keeps files; it isn't a database.** Each write is one signed push, made on the version it read. When two devices change one file, the later write is refused and the app reads again. It suits notes and settings, not many small writes a second.
- On ur.io, `ListenTls` returns an error that says a page can't serve, and names the person's devices that can.

#### 55.9 The stores

- **Apple.** Guideline 2.5.2 says apps may not "download, install, or execute code which introduces or changes features or functionality of the app", and makes an exception "in limited circumstances" for apps that teach, develop or test code, if the source is "completely viewable and editable by the user". 4.7 allows some software not in the binary, naming HTML5 and JavaScript mini apps and plug-ins, with rules on moderation, an index and native APIs. Neither names wasm.
- **So at first** a phone runs only what the person or their agents built, with the source always open to view and edit, and no gallery or share link (Q-WASM-4). App Review is asked before the feature is built for iOS.
- **Google Play** bars downloaded executable code, but not "code that runs in a virtual machine or an interpreter".

#### 55.10 Alternatives considered

| Alternative | Why not |
|---|---|
| A wasm program that embeds sidecar | It doesn't build for `wasip1`; each app would need a device identity and keys of its own; about 58 MB each |
| wazero on phones too | Interpreted there: 36 s for work the web engine does in 0.6 s |
| The compiler as native code inside the phone app | Fast, but both tools keep global state and exit the process, so a second build needs a new process, which iOS doesn't allow. The web view gives a clean start each time |
| Building only on a desktop or enclave | CO-188: every app builds |
| TinyGo | Smaller files, but it needs LLVM, which isn't Go, and supports less of the library |
| A Go interpreter | No compiler to carry, but slower and not all of Go |
| The app coordinates: it publishes, and calls the wasm for each request | CO-190. It also needs a new contract for each feature, where the bridge needs one |
| Go apps act as the person | CO-191. A bug or a hostile visitor would reach all their mail and files |

#### 55.11 Decisions proposed

| ID | Decision |
|---|---|
| D-WASM-1 | The toolchain is Go's own compiler and linker, copied by script from the pinned release with the wasm backend alone |
| D-WASM-2 | Every app builds and runs (**decided**, CO-188) |
| D-WASM-3 | One target, `wasip1`: wazero runs it on desktops and in enclaves, the web engine on phones and ur.io |
| D-WASM-4 | The bridge is event-driven, needs no shared memory, and has one import module for each area |
| D-WASM-5 | Calls use the root package's tool handlers and checks, never `mcp/`, which the sdk may not link; streams are written by hand |
| D-WASM-6 | A Go app acts as itself; permissions belong to the file's hash (**decided**, CO-191) |
| D-WASM-7 | It runs apart from every key: its own web view on phones, an opaque-origin frame on ur.io |
| D-WASM-8 | No VPN component links or loads any of it (**decided**, CO-188) |
| D-WASM-9 | Agents may build and run Go apps on a person's device, with no permission beyond their run's own (**decided**, CO-192) |
| D-WASM-10 | The first version has "Keep running on", and has no sharing and no screens of a Go app's own (**decided**, CO-192) |

#### 55.12 Questions

- **Q-WASM-1. As whom does a Go app act?** *Options:* (a) itself, with what the person gave it; (b) the person. *Answer:* (a). *Decider:* owner, decided 2026-12-24 (CO-191).
- **Q-WASM-2. What are they called, and what are the commands?** `ur run` already runs a task on a harness's model (CF-23), and "program" is taken (§29). *Options:* (a) "Go apps", with `ur go build` and `ur go run`; (b) the owner's `ur-go-build` and `ur-run`, renaming today's `ur run`. *Answer:* (a). *Decider:* owner, decided 2026-12-24 (CO-192).
- **Q-WASM-3. May agents build and run Go apps on a person's device?** *Options:* (a) yes, in the same sandbox, with no permission beyond the run's own; (b) people only; (c) agents build, and a person taps Run. *Answer:* (a). It gives agents on a device a way to compute without a shell. It changes IC-36's "starts a process", since a desktop build starts our compiler. *Decider:* owner, decided 2026-12-24 (CO-192). It adds to CO-6, which gave agents on a device only the tools bundled with sidecar: the compiler and the sandbox are now among them, and there is still no shell.
- **Q-WASM-4. May people share Go apps?** *Options:* (a) not at first; (b) source only, which the receiver builds; (c) the file. *Answer:* (a), then (b) once Apple has answered. *Decider:* owner, decided 2026-12-24 (CO-192).
- **Q-WASM-5. When is "Keep running on" built?** *Options:* (a) with the first version; (b) later. *Answer:* (a). Without it an API made on a phone stops when the app closes. *Decider:* owner, decided 2026-12-24 (CO-192).
- **Q-WASM-6. Do Go apps get a screen in the app?** *Options:* (a) not at first: text, files, and pages they publish; (b) their own page shown in the app, from the first version. *Answer:* (a). It also keeps the first Apple review simpler. *Decider:* owner, decided 2026-12-24 (CO-192).
- **Q-WASM-7. Where do modules come from?** *Options:* (a) Go's public proxy and checksum database, fetched through URnetwork's network; (b) only modules the person has put in EVS. *Recommended:* (a), kept in EVS after the first fetch. The proxy sees module names and an exit's address, not the person's.
- **Q-WASM-8. Does the library ship prebuilt or as source?** *Recommended:* prebuilt, 21 MB with xz. Source is 7 MB, but building all of it took 28 s of CPU on the test Mac.
- **Q-WASM-9. Is the desktop compiler inside `ur`, or a file beside it?** *Recommended:* beside it, in the same signed release. It adds 21 MB, and most commands never use it.

#### 55.13 Risks

| Risk | Answer |
|---|---|
| Apple refuses it | Ask first (55.9). The other apps don't depend on the answer |
| A real phone is much slower than the simulator, or ends a web view that uses too much memory | The first step measures an older iPhone and a mid-range Android before anything else is built |
| Go moves its internal packages | The copy follows `cmd/dist`'s list, which Go keeps working for its own build. A release that breaks the script keeps the last toolchain |
| A security fix in Go | The toolchain follows the release's pinned Go, and files built with a version that has a known hole say so, with Rebuild |
| A hostile visitor takes over a Go app | It reaches its own folder and nothing else; outward acts wait for the person (55.6) |
| Two devices write one file | The second write is refused, never merged silently (55.8) |

#### 55.14 Order

1. **Prove it on real phones:** the toolchain and one bridge call in a web view inside our apps, on an older iPhone and a mid-range Android. Ask App Review.
2. **The bridge against a real sidecar on a desktop:** `ListenTls`, EVS, permissions and the record.
3. **The driver and modules,** then the toolchain in every app.
4. **Phones and ur.io.**
5. **"Keep running on",** and WASM-1.
6. **The remaining areas,** moving handlers out of `mcp/` as each is added, then Go's own `net`.

### Changes to the current text

Written against the text as it stands on 2026-12-24, and checked again at the fold.

1. **§2.4, IC-36.** After "or starts a process", add ", but for sidecar's own Go compiler (§55.3)" (Q-WASM-3). A new invariant: "A Go app holds no key and acts only within its own permissions (§55.6)."
2. **R-HARN-4 and §42.7, "No shell on a device".** Add that agents may build and run Go apps, in a sandbox that is no shell (Q-WASM-3).
3. **§15.1.** Rows for `ur go build <folder>`, `ur go run <file>`, `ur go ls`, `ur go stop` and `ur go permissions`.
4. **§15.2.** `go_build` and `go_run` (Q-WASM-3).
5. **§7.8.** A Go app that serves anyone outside the network counts as tainted.
6. **§20.9.** A skill, `sidecar-go`, for the `ur` package. Its description goes through §54.4's check.
7. **DESIGN §18.4, the features table.** A row, "Go apps: build and run": fg, fg, yes, no for the extension; ur.io builds and runs, and never listens.
8. **DESIGN §18.8.** The Go app's frame, its opaque origin and its `MessagePort`. The key origin's policy stays as it is.
9. **DESIGN §18.10.** The `ios_extension` leg's "never" row gains the toolchain, wazero and the bridge; and `sidecar.wasm` links none of them.
10. **DESIGN §13.7.** An app listener's connections may be handed to a Go app.
11. **DESIGN §16.** A caller kind for Go apps, beside the confirmed person, MCP and hooks (`identity_act.go:52`).
12. **DESIGN §4; `dependencies.yml`; `NOTICE`.** The Go toolchain (BSD-3-Clause) and wazero (Apache-2.0).
13. **DESIGN-UI.** The build screen, the permissions card, the Go app's page with its log, and "Keep running on".
14. **INTEGRATION.md.** The tests below.

### Tests

All gate the third pass. **WASM-1 is the acceptance test** (CO-191).

| Test | Priority | It holds when |
|---|---|---|
| **WASM-1. The API on a phone** | P0 | On a phone host, the scenario's source is built and run. Its own `main()` publishes `api`, and nothing else sets it up. A visitor stores a note and reads it back through the TLS edge; the edge and EVS's servers hold no plaintext of it, by canary. "Keep running on" starts the same file on a second device. The phone's app closes, and the visitor reads the same note at the same address |
| **WASM-2. Every app builds, every app runs** | P0 | One source is built on each app, and each file runs on every app with the same output |
| **WASM-3. One source, one file** | P0 | The files built on each app, native compiler and wasm compiler alike, are byte-identical |
| **WASM-4. Only what it was given** | P0 | A Go app given one folder is refused another folder, the vault, mail and a second host. A file whose import list lacks mail can't call it, even with its bytes edited to try, since the edited file is another file |
| **WASM-5. A changed file asks again** | P0 | After a rebuild with one line changed, no earlier permission applies until the person agrees |
| **WASM-6. Never the person** | P0 | A Go app can't approve, read a key or a secret, or change a member, device or policy, by any call the bridge accepts |
| **WASM-7. Serving strangers** | P0 | While `api` is public, a request that makes the app send mail or spend waits for the person, and the visitor gets an error |
| **WASM-8. Apart from the keys** | P0 | On ur.io and on phones, a hostile file finds no key origin storage, cookie, network connection or app file |
| **WASM-9. Refusals are errors** | P1 | A refused publish, a page that can't listen, an offline store and a changed file each reach the Go app as their own error, and none ends the app unasked |
| **WASM-10. Go's own code works** | P1 | Goroutines, `time.Sleep`, deadlines, `http.Serve` and `http.Get` behave as in Go's own tests for them |
| **WASM-11. One that never yields** | P1 | An endless loop is stopped by the person within a second, on each app, and the app stays usable |
| **WASM-12. Not in the VPN** | P0 | The `ios_extension` leg and Android's VPN service link no toolchain, wazero or bridge, and their size limits hold |
| **WASM-13. A module that lies** | P0 | A module whose bytes don't match its checksum is refused, and nothing it holds runs |
| **WASM-14. An agent's Go app** | P0 | On a device, an agent builds and runs a Go app. It gets nothing the agent's run lacks, a tainted run's app is tainted, and no process but our compiler starts |

### Research

- Go 1.27.5's source: `cmd/dist/buildtool.go` for the copy and its list. Go's release notes for 1.27 mention wasm only for its experimental SIMD packages.
- wazero v1.12.0's README and source. The WASI post on Go's blog (2023-09-13), for `wasip1` having no full sockets.
- Apple's App Review Guidelines, 2.5.2 and 4.7, and Google Play's Device and Network Abuse policy, read 2026-12-24. How they apply to wasm is our reading.
- The code at 54e4cb6b7. No papers were used, so nothing is filed in factury.

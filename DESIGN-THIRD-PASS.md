# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. It follows that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass".

**Entries 1 and 2 are folded, and their text here no longer governs the build.** The owner asked on 2026-12-23: "Please update the design documents with all ammendemnts and changes". The design is DESIGN-COMPUTE.md §52 and §53, as it was built. What stays here is the evidence behind it: what was measured, what the reviews found, and the sources.

**Entry 3 is folded in part.** Its opening check and the detector behind it (54.2 and 54.4) run before launch (CO-186). They are DESIGN-COMPUTE.md §54 as they were built, with Q-SKO-1, Q-SKO-5 and Q-SKO-6. The rest waits for the third pass here, and none of it governs the current build. Q-SKO-4 waits with the eval suite's part. Q-SKO-2 and Q-SKO-3 are the owner's to answer, and the standing answer (CO-188) doesn't cover them, since [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) says not to start those parts on the recommendation alone.

**Entry 4 is folded.** It is tuning in the app. The design is DESIGN-COMPUTE.md §55. Its core is in, and no released app has it yet (2026-12-24). How a result that someone sends in is checked (55.8) rests on a simulation with made-up runs, and none of the new tasks is written yet.

**Entry 5 is folded.** It reverses Q-GW-4: a person may connect their own provider API keys ([owner decision 1136](DESIGN.md#od-1136)). The design is DESIGN-COMPUTE.md §56. Its core and `ur provider-key` are in, and no released app has a screen for it yet (2026-12-24).

**Go apps, a second entry numbered 4, is folded, and its text here no longer governs the build.** The owner added it on 2026-12-24, beside the work on the entry on tuning. Its handoff note had it wait for the third pass. The same day the owner decided that it is part of this release: "include go apps in the release" ([owner decision 1192](DESIGN.md#od-1192)). The design is DESIGN-COMPUTE.md §58, and none of it is built yet. Name it "Go apps" and not "entry 4", since that is tuning's number too.

**The owner's design of 2026-12-24 is folded, and its text here no longer governs the build.** The owner handed it over on 2026-12-25: "There is a design change, here is the handoff", and "please incororate and fully implement" ([owner decision 1301](DESIGN.md#od-1301)). It changed Go apps and added two entries, which it numbered 5 and 6. They are entries 7 and 8 here, since those numbers were taken:

- *Go apps* (its entry 4): each run gets a device and a sidecar of its own, and a Go app can follow a folder. DESIGN-COMPUTE.md §58 has it.
- *Entry 7* (its entry 5): ur.io's "Post-AI Privacy", the products page's screens, and five features of the apps. DESIGN-UI.md has them, under "ur.io" and "Five features of 2026-12-24".
- *Entry 8* (its entry 6): the privacy tiers. DESIGN-COMPUTE.md §59 has them.

All of it is being built, and nothing of it is in a released app (2026-12-25). The tiers, the privacy page's heading and Go apps' new bridge are part of the first release ([owner decision 1303](DESIGN.md#od-1303)).

**Its numbers changed at the fold, since the old ones mean other work here:**

| In the design as it was handed over, in its handoff notes and in `design/mocks` | In the other documents |
|---|---|
| CO-193 to CO-201 | CO-199 to CO-207 |
| UI-112 to UI-155 | UI-138 to UI-181 |
| Q-UI-112 to Q-UI-133 | Q-UI-139 to Q-UI-160 |
| D-UI-S1 to D-UI-S10 | D-UI-159 to D-UI-168 |
| T73, the page of the tiers | T86 |
| §55, Go apps | §58 |
| §56, the tiers | §59 |
| Its numbers for R-WASM, D-WASM, Q-WASM, D-PMT, Q-PMT and the tests | the same |

**Entry 6 is folded.** It is git on hosts outside URnetwork, with the person's own SSH key. The design is DESIGN-COMPUTE.md §57. Its core is in, and no app has it yet (2026-12-24).

**Numbers taken outside this file.** CO-192 is `ur`'s releases. The next free numbers are §60 and CO-208.

**Where a number went.** §52.1 to §52.9 and §53.1 to §53.11 kept their numbers in DESIGN-COMPUTE.md, so a code comment that names this file and a section, such as "DESIGN-THIRD-PASS §53.4", means DESIGN-COMPUTE.md's section of that number. Two numbers moved: the orders of work (once 52.10 and 53.12) are done or are in the lists of what waits, and the wait first numbered K-141 is K-143, since DESIGN-MCP.md on the main branch had already taken K-141 and K-142. Two owner statements moved as well, since entry 3's were published first: CO-187 (long sessions) was CO-184, and CO-188 (the standing answer) was CO-185, so a commit from before 2026-12-23's merge may name them by the old number.

## Entries

| # | Entry | Owner statements | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181 | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; DESIGN-DETAILS.md 8.2.11; the `sidecar-git` skill | folded |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183 | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §7.9, §12.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15, §42.11 and Appendix K; DESIGN.md §5.9 | folded |
| 3 | [Skills: opened, and helping](#3-skills-opened-and-helping-co-184) | CO-184, CO-185, CO-186 | 2026-12-23 | DESIGN-COMPUTE.md: a new §54, and edits to §18, §18.1, §20.9, §31.4, §31.10, §31.14.1 and §41.19; DESIGN.md §16.7; DESIGN-UI.md T51 and T53; INTEGRATION.md's TMPL-15 and HIMP-7. For the implementer: [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) | the opening check folded (54.2, 54.4); the rest not folded |
| 4 | [Tuning in the app](#4-tuning-in-the-app-co-189) | CO-189, with owner decisions 1136 and 1137 | 2026-12-23 | DESIGN-COMPUTE.md: a new §55, and edits to §2.4 (IC-44), §18.1, §28.6, §31.2, §31.4 and §31.14.1; INTEGRATION.md's TUNE tests; DESIGN-UI.md T49 and a new screen | folded |
| 5 | [Your own provider keys](#5-your-own-provider-keys-co-190) | CO-190 (owner decision 1136) | 2026-12-23 | DESIGN-COMPUTE.md: a new §56, and edits to the non-goals, §2.8, §6.3, §6.4, §8.12 (Q-GW-4), §9.13, §15.1, §16.4, §30.8, §30.10, §40.13, §46, §47.5 and §47.6; DESIGN-UI.md A6, T4, T7 and T49; the security page and the Bot page of the site | folded |
| 4 | [Go apps: built and run on every app](#4-go-apps-built-and-run-on-every-app-co-187) | CO-187 to CO-195 as it numbers them (CO-193 to CO-201 since the fold) | 2026-12-24 | DESIGN-COMPUTE.md: a new §58, and edits to §2.4, §7.8, §15.1, §15.2, §20.9 and §42.7; DESIGN.md §4, §13.7, §16, §18.4, §18.8 and §18.10; DESIGN-UI.md; INTEGRATION.md. For the implementer: [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md) | folded |
| 6 | [Git on outside hosts, with the person's own SSH key](#6-git-on-outside-hosts-with-the-persons-own-ssh-key-co-191) | CO-191, with owner decisions 1146, 1147 and 1157 | 2026-12-23 | DESIGN-COMPUTE.md: a new §57, and edits to §13.5, §13.11, §16.3 and §16.4; DESIGN.md §2.6, §2.8, §11.11 and §16.8; INTEGRATION.md's GITH tests; DESIGN-UI.md's page "Git and sign-ins" is still to come | folded |
| 7 | [ur.io: "Post-AI Privacy", real screens on the products stack, and five features](#7-urio-post-ai-privacy-real-screens-on-the-products-stack-and-five-features) | UI-112 to UI-155 as it numbers them (UI-138 to UI-181 since the fold) | 2026-12-24 | DESIGN-UI.md: "ur.io", "Five features of 2026-12-24", and T1, T3, T43, T46, B6, B18, B25, BR1 and BR2; DESIGN-COMPUTE.md §39.8, §39.11 and §39.12; DESIGN.md §3.7, §12.7 and §15.9; INTEGRATION.md. For the implementer: [SITE-SLICES-HANDOFF.md](SITE-SLICES-HANDOFF.md) | folded |
| 8 | [Private model tiers](#8-private-model-tiers) | CO-196 to CO-201 as it numbers them (CO-202 to CO-207 since the fold) | 2026-12-24 | DESIGN-COMPUTE.md: a new §59, and edits to §2.8, §4.3, §5.4, §6.4, §7.12, §11.7, §16.4, §21.6, §23.5 and §47.6; DESIGN-UI.md's T86 and the pills; INTEGRATION.md's PMT tests. For the implementer: [MODEL-TIERS-HANDOFF.md](MODEL-TIERS-HANDOFF.md) | folded |

**The rest of the fold of entries 1 and 2.** The changes for long sessions (CO-187, 2026-12-22) had no entry here. The same fold wrote them into DESIGN-COMPUTE.md §7.6, §7.7, §24.5 and §24.6, with [the LONG tests](INTEGRATION.md#long-1).

**What the fold left open:**

- *Not built, or not in the code yet.* DESIGN-COMPUTE.md's 52.10 and 53.12 list each part. The largest are `ur jj` with its bench and the executed drop's applier.
- *One edit not made.* Entry 2's "one fetch of a ref at a time on a device, its result shared", for §13.4, was not built, so §13.4 does not say it. DESIGN.md §16.7 says since 2026-12-24 when a hook answers.
- *A test in part, and one with no entry in INTEGRATION.md.* MANY-1 (200 agents, one log) holds for the log alone. Its test of 200 agents recording tool calls comes with the record's code. MANY-13 (200 agents on one desktop for 10 minutes, no call failing for a device limit, shared waits under 100 ms at p95, text still streaming; on a machine of its own) has no test.
- *The owner's decision list.* CO-180 to CO-184 and CO-186 to CO-188 are not yet entered as numbered owner decisions in design/source/owner/DECISIONS.md. The next records fold does that, as it did for CO-133 to CO-140.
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

**Status.** Drafted 2026-12-23. CO-186 decides Q-SKO-1: part B, with 54.2's detector, is built and run before launch. It was built on 2026-12-24 and is folded as [DESIGN-COMPUTE.md §54](DESIGN-COMPUTE.md#54-skills-opened-and-helping). Parts A, C and D wait here for the third pass. The implementer's note is [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md).

### Summary

**A skill can fail in two ways, and we measure them as one.** The model may never open it, or may open it and get no help. The first is fixed in the description, the second in the text. The bench, the eval suite (§41.19) and the tests of our own skills don't tell them apart.

| Part | What | Recommended |
|---|---|---|
| A | **Count openings** wherever a skill is measured, and never judge the text of a skill nobody opened | Yes, first |
| B | **An opening check on the skills we ship**, asked for in a person's words | **Decided:** before launch (Q-SKO-1, CO-186). Built and folded |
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

Folded on 2026-12-24: [DESIGN-COMPUTE.md §54.2](DESIGN-COMPUTE.md#542-what-counts-as-an-opening), as built. Codex is judged by its own rollout file and not by "a command that completes", and the answer's text decides in every harness. `ur skills read` isn't built.

Rule files such as AGENTS.md and CLAUDE.md are always read and have no rate, which matters for part A.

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

Folded on 2026-12-24: [DESIGN-COMPUTE.md §54.4](DESIGN-COMPUTE.md#544-the-opening-check-on-our-own-skills), as built. No pair has been run in full yet. By the check's own measure all six pairs would cost about $88, where this entry had guessed $177.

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

Those of the opening check are in DESIGN-COMPUTE.md §54.7.

| Alternative | Why not |
|---|---|
| The paper's long-term notes | No measurable gain, for $11 to $32 more a tuning run (p. 14). WikiSkill (arXiv 2608.27454) reports the opposite on other tasks, so the bench's search record stays as it is and doesn't grow into one |
| acumen's code | MIT, but built around Python packages and exact-match answers. Our checkers run tests. Its way of detecting an opening was the start of ours, which reads the answer and not the command |
| Ten rounds of tuning | Most of the gain came in the first, and 86% to 98% of the cost is measuring (p. 14) |

#### 54.8 Decisions proposed

D-SKO-1, D-SKO-2 and D-SKO-4 are folded. D-SKO-2 still has to be built for the eval suite.

| ID | Decision |
|---|---|
| D-SKO-3 | The eval suite gains the verdict *rarely opened*, which judges no text and proposes no removal |
| D-SKO-5 | A drafting model sees which practice runs failed and which opened the skill, never the tests (changes D-HIMP-5) |
| D-SKO-6 | A draft's commands run before the draft is measured |
| D-SKO-7 | The eval suite can write a first skill for a library the person names, from failed runs |

#### 54.9 Questions

Q-SKO-1, Q-SKO-5 and Q-SKO-6 are folded.

- **Q-SKO-2. May a drafting model see which practice runs failed?** *Options:* (a) yes: pass or fail, opened or not, and whether a limit was hit, never the tests; (b) no, as D-HIMP-5 has it. *Recommended:* (a). It is what the paper's gain rests on, and the measuring tasks stay unseen. *Decider:* owner, since it refines Q-HIMP-5.
- **Q-SKO-3. Is "Teach your agents this library" built?** *Options:* (a) yes, after A and C work; (b) no. *Recommended:* (a). It is the part a person would notice, and small models gain most. *Decider:* owner.
- **Q-SKO-4. Below what rate is a skill *rarely opened*?** *Options:* half; a third; three quarters. *Recommended:* half. Below it, most of the measurement is of runs the skill never touched. It is a setting, and the first runs may move it.

#### 54.10 Risks

Those of the opening check are in DESIGN-COMPUTE.md §54.10.

| Risk | Answer |
|---|---|
| Pass or fail helps a draft guess the tests | One bit a run, no test names or output, and it is measured on other tasks |
| A library's skill goes stale as the library changes | The eval suite measures it again when its text, the model or the CLI changes, and monthly |

#### 54.11 Order

1. **The opening check** (54.4), before launch (Q-SKO-1). Built and folded.
2. **Openings in the eval suite and the bench** (54.3), with the worker that places a skill.
3. **Drafts from failures** (54.5).
4. **A first skill for a library** (54.6).

### Changes to the current text

Written against the text as it stands on 2026-12-23, and checked again at the fold. Items 5 and 6, §18.1's bullet in item 3 and DESIGN §16.7's part are made, with the opening check. The rest waits with its part.

1. **§41.19.** The `runs` row gains "a skill is placed where its harness reads skills, never pasted (§54.3)". The `statistics` row gains the opening rate and the difference on opened runs. The `verdict` row gains *rarely opened*. The `drafts` row's "never their tests or results" becomes "with which of them passed and which opened the skill, never their tests (§54.5)". The `acts` row gains "a skill rarely opened gets no removal".
2. **§31.14.1, "The eval suite's drafts".** The `from` row changes the same way, and a `checked` row gives 54.5's commands. In the table of what each party sees, the drafting model's provider "never sees" the tests, and no longer the results. **D-HIMP-5** follows. The bench's own search is unchanged: its tripwire still stops a checker's output (D-HIMP-11).
3. **§31.4, per-call rates; §18.1, "Score and cost".** Add "skills opened, by skill". §18.1 gains a bullet for the opening check.
4. **§31.10, Teacher packs.** After "its body loaded only then", add "each skill's openings counted (§54.3)".
5. **§20.9.** "a short core, `sidecar`, which every session loads" becomes "which sidecar's Harness puts in every prompt, and an attached harness opens (§54.4)". The description rule gains "in the words a person would use". D-SKILL-14 and DESIGN §16.7 follow. The owner's words in Q-SKILL-6 stay as they are.
6. **§18, the Integration skills row.** Add the opening check.
7. **DESIGN-UI T53.** Add "Opened in 31 of 36 runs", "Rarely opened: its text wasn't judged", and "always read" for rule files. **T51** gains the library to teach, for Q-SKO-3.
8. **INTEGRATION.md.** TMPL-15 and HIMP-7 gain the opening rate in their reports.

### Tests

SKO-1, SKO-4 and SKO-5 gate the opening check, before launch (Q-SKO-1), and are in INTEGRATION.md from [SKO-1](INTEGRATION.md#sko-1) on. The others gate the third pass.

| Test | Priority | It holds when |
|---|---|---|
| **SKO-2. An unopened skill isn't blamed** | P0 | A scripted skill that would help is opened in 5 of 36 runs. The verdict is *rarely opened*, with no removal proposed. Opened in all 36, the same skill *helps* |
| **SKO-3. Placed, not pasted** | P0 | In the skill's arm its text is in the harness's skill folder and absent from the first request. In the no-skill arm it is nowhere the agent can reach |
| **SKO-6. Drafts see failures, never tests** | P0 | The drafting model's input marks each practice run passed or failed and opened or not. Canaries in the tests' names, text and output, and in every measuring task, never appear |
| **SKO-7. A draft with a broken command is never measured** | P1 | A draft naming a command that exits non-zero goes back once, then is dropped, and no measuring run is charged for it |
| **SKO-8. A first skill for a library** | P1 | On a repository with a scripted internal CLI, the no-skill runs come first, one skill is drafted, and a helping one opens a pull request that waits for a tap. With eight tasks to measure on, nothing runs |
| **SKO-9. Nothing leaves** | P0 | A person's openings and reports reach URnetwork's servers only as ciphertext, and never the bench |

### Research

- **acumen: optimizing package-specific agentic skills** (arXiv 2612.27552v1), read in full, its numbers checked against the PDF. Notes and a copy are in factury's research/papers, as acumen-2612.27552. Its code was read, not run, at 6ef2513 (2026-12-18), for how it detects an opening.
- **Skill-Use** (arXiv 2608.04828), **Skill Following** (arXiv 2609.00549) and **WikiSkill** (arXiv 2608.27454) were read as abstracts only. The first two also find that opening a skill and following it are separate problems. No number here rests on them, so they aren't filed.
- **SkillsBench** and **SWE-Skills-Bench**, already in factury.
- The code at 160ad8e79. No skill's opening rate had been measured then.

## 4. Tuning in the app (CO-189)

### The owner's words

> CO-189: "I want you to build the tuning flow into the app, so that a user can self tune with their connected credentials. I want the user to be able to submit tuning results via the feedback channel. I will run the tuning on my network with my provider credenitals and share the results. Does that make sense?" (2026-12-23)

> [Owner decision 1136](DESIGN.md#od-1136) (2026-12-23), on a person's own provider API keys: "Yes, for agents too". DESIGN-COMPUTE.md §56 has them.

> [Owner decision 1137](DESIGN.md#od-1137) (2026-12-23), on where the test tasks live: "if so the repo needs to be public. I prefer we just keep them at sidecar/bench", and then: "if they are bundled into the app they have to be public since the app requires reprodicible open source".

**Status.** Drafted 2026-12-23, and folded on 2026-12-24 into DESIGN-COMPUTE.md §55, once its core had joined. No released app has a screen for it, and no real tuning has been run.

### Where the design is

DESIGN-COMPUTE.md §55 holds it, each part under the number it had here. The edits to other sections are made there. The tests are INTEGRATION.md's [TUNE tests](INTEGRATION.md#tune-1). The apps' screens are DESIGN-UI.md's.

**An earlier position changed.** Q-AMP-5 (CO-59) keeps what URnetwork tunes away from anyone's runs. A person who sends a result gives us numbers from their runs. We still tune only on our own tasks, and the numbers only say where to look.

### Research

- The code at a082986a0, read, not run.
- Three simulations for this entry (the verdict, the new tasks, the rule's numbers), on made-up runs. They say how many runs a verdict needs if real runs vary as assumed. The first real tuning checks that.
- Held-out sets that wear out by reuse are why the tasks rotate. No paper was read for it.

## 5. Your own provider keys (CO-190)

### The owner's words

[Owner decision 1136](DESIGN.md#od-1136), 2026-12-23. Asked: "For tuning in the app, may people connect their own provider API key (for example Anthropic, OpenAI or a provider of open models), to be used for tuning runs only? Today the app connects ChatGPT, Grok and Google plans, and the design says a person's own API keys never go in." The owner chose **"Yes, for agents too"**.

The choice was explained to the owner as: "People could also run their everyday agents on their own keys. This reverses the earlier rule completely, and those runs would no longer go through your compute balance, so you'd earn nothing on them."

Asked the same day whether other agent programs, such as Claude Code or Codex, may use a person's own key through the app, as they may use a ChatGPT or Grok plan, the owner chose **"Yes, off at first"**. It is part of decision 1136 (Q-OWN-5).

**What the owner wasn't asked,** and is this design's reading or proposal: that Google, xAI, OpenRouter and an address of the person's own count too (the question's list was "for example"), and everything about limits, Teams and enclaves. That a program's switch needs a limit on the key is this design's rule, not the owner's words.

**Status.** Drafted 2026-12-23, and folded on 2026-12-24 into DESIGN-COMPUTE.md §56, once its core and `ur provider-key` had joined. No released app has a screen for it.

### Where the design is

DESIGN-COMPUTE.md §56 holds it, each part under the number it had here. The edits to other sections are made there and in DESIGN.md §2.6. The tests are INTEGRATION.md's [OWN tests](INTEGRATION.md#own-1). The apps' screens are DESIGN-UI.md's A7 to A9.

**An earlier position changed.** Q-GW-4 kept a person's own API keys out of the gateway and the daemon. Its answer, the texts that repeat it and §46's Gemini key say so now.

### Research

Read on 2026-12-23. No provider was called and no key was used.

- **Anthropic:** [overview](https://platform.claude.com/docs/en/api/overview) (`Authorization: Bearer` first), [keys](https://platform.claude.com/docs/en/manage-claude/api-keys) (how they begin; a key for the whole organization), [list models](https://platform.claude.com/docs/en/api/models/list) (window, output, efforts and thinking types per model; no prices), [errors](https://platform.claude.com/docs/en/api/errors), [versions](https://platform.claude.com/docs/en/api/versioning) (`2026-10-21` removes `temperature`, `top_p` and `top_k`), [streaming](https://platform.claude.com/docs/en/build-with-claude/streaming), [thinking with tools](https://platform.claude.com/docs/en/build-with-claude/thinking/reference/tool-use), [effort](https://platform.claude.com/docs/en/build-with-claude/effort), [caching](https://platform.claude.com/docs/en/build-with-claude/prompt-caching), [prices](https://platform.claude.com/docs/en/about-claude/pricing), [spend caps](https://platform.claude.com/docs/en/api/rate-limits), [retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention).
- **OpenAI:** [list models](https://developers.openai.com/api/reference/resources/models/methods/list) (ids only), [models](https://developers.openai.com/api/docs/models), [prices](https://developers.openai.com/api/docs/pricing), [error codes](https://developers.openai.com/api/docs/guides/error-codes), [caching](https://developers.openai.com/api/docs/guides/prompt-caching), [your data](https://developers.openai.com/api/docs/guides/your-data), [spend limits](https://developers.openai.com/api/docs/guides/production-best-practices).
- **Google:** [the OpenAI-compatible API](https://aistudio.google.com/docs/openai) ("still in beta"), [models](https://aistudio.google.com/api-reference/models), [prices](https://aistudio.google.com/docs/pricing), [terms](https://aistudio.google.com/docs/terms), [errors](https://aistudio.google.com/docs/api-errors), [thought signatures](https://aistudio.google.com/docs/thought-signatures?generate-content=true), and where the compatible form carries them, on [Google Cloud's page](https://docs.cloud.google.com/gemini-enterprise-agent-platform/models/thinking/thought-signatures).
- **xAI:** [models](https://docs.grok.com/developers/rest-api-reference/inference/models) (window, efforts and prices, in cents for 100 million tokens), [Responses](https://docs.grok.com/docs/api-reference), [errors](https://docs.grok.com/developers/debugging.md), [security](https://docs.grok.com/developers/faq/security.md). docs.x.ai sends readers to docs.grok.com. No page says when `api.x.ai` ends.
- **OpenRouter:** [calls](https://openrouter.ai/docs/api-reference/overview), [the current key](https://openrouter.ai/docs/api-reference/api-keys/get-current-api-key), [models](https://openrouter.ai/docs/guides/overview/models), [choice of host](https://openrouter.ai/docs/guides/routing/provider-selection), [reasoning](https://openrouter.ai/docs/use-cases/reasoning-tokens), [errors](https://openrouter.ai/docs/api-reference/errors), [what it keeps](https://openrouter.ai/docs/guides/privacy/data-collection).
- **Not found in any page:** the exact body of a wrong key's answer at xAI, whether a restricted OpenAI key may list models, how Google's, xAI's and OpenAI's keys begin, and a way to tell from outside whether a Google key's project has billing. The release check looks at the first two.

**The next entry, Go apps, keeps the numbers it was written with.** In it CO-187 to CO-195 are its own owner statements and §55 is its own section. Elsewhere those numbers mean long sessions, the standing answer, tuning, own provider keys, git access and `ur`'s releases, and tuning's section. At the fold CO-187 became CO-193, CO-188 became CO-194, CO-189 became CO-195, CO-190 became CO-196, CO-191 became CO-197, CO-192 became CO-198, CO-193 became CO-199, CO-194 became CO-200, CO-195 became CO-201, and §55 became §58. Its R-WASM, D-WASM, Q-WASM and WASM numbers stayed ([owner decision 1191](DESIGN.md#od-1191)).

## 4. Go apps: built and run on every app (CO-187)

### The owner's words

> CO-187: "I want to evaluate bundling a go compiler into the default ur toolset (ur-go-build), which can compile to wasm, and a pure go wasm runtime to run wasm programs (ur-run). Does the go core lib make it possible to bundle the build code?" (2026-12-24)

> CO-188: "The use case i'd like to support is to be able to build go programs as wasm and run them on all apps"; then, of a plan that built on phones last, "i wasn tto be able to build on all apps and run on all apps"; and of memory, "the ios app can use a lot of memory. it's only the network extension that is constrained, but we don't need the full sidecar in the network extension" (2026-12-24)

> CO-189: "Please map out the following scenario to the proposal: i want to build an api on my phone that responds to requests using the tls edge, and stores and reads data from my evs. could a wasm program embed sidecar to do this?" (2026-12-24)

> CO-190: "Expanding ` Small ur package that calls sidecar` can we provide a bridge for most sidecar functionality in the running sidecar to the wasm? in this way the wasm program itself would set up the listentls and not require an external coordinator to set it up on its behalf" (2026-12-24)

> CO-191: "`I recommend as itself.` accepted" (2026-12-24), answering "Should a program act as you, or as itself with only the permissions you gave it?"; and "go ahead", answering "Want me to write this up as entry 4 of `DESIGN-THIRD-PASS.md`, with programs acting as themselves and your phone API as the acceptance test?"

> CO-192: Answered five questions one at a time (2026-12-24), each with its recommended option: Q-WASM-2 "Go apps (Recommended)"; Q-WASM-3 "Yes, in the sandbox (Recommended)"; Q-WASM-4 "Not at first (Recommended)"; Q-WASM-5 "Yes, first version (Recommended)"; Q-WASM-6 "Not at first (Recommended)".

> CO-193: "the go app ur bridge needs to include filesystem notify for evs filesystem change events" (2026-12-24)

> CO-194: "For the wasm bridge, i really want a device+side remote that connects to a new device+sidecar per wasm process, so that we can allocated and clean up one device+sidecar per wasm process cleanly. the device+sidecar remote should use a local in memory pipe for communication between the wasm sandbox and the outer process" (2026-12-24)

> CO-195, on Q-WASM-13, may a Team member who isn't an admin approve a Go app: "Yes, within their access (Recommended)" (2026-12-24)

**Status.** Drafted 2026-12-24, and folded the same day into DESIGN-COMPUTE.md §58. It is part of this release: "include go apps in the release" ([owner decision 1192](DESIGN.md#od-1192)). CO-188 decides that every app builds and runs, and CO-190 that the app sets itself up through a bridge. CO-191 decides Q-WASM-1, and CO-192 decides Q-WASM-2 to Q-WASM-6. Amended the same day for CO-193 (a Go app can follow a folder) and CO-194 (each run has a device and a sidecar of its own), and folded again on 2026-12-25. CO-195 decides Q-WASM-13. The other questions are settled on their recommended answers ([owner decision 1302](DESIGN.md#od-1302)). The implementer's note is [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md).

### Summary

**A person writes Go in any app, builds it there, and runs the result on any of their devices.** The result is one `.wasm` file, a **Go app**. Each time it runs, the app makes it **a new device and a new sidecar**, and joins them to it by a pipe in memory. Its own `main()` publishes a name at the TLS edge and keeps its data in EVS through them. When it ends, both are closed and nothing is left. The Go app holds no key, and its sidecar holds keys only to what the person approved for that file.

| Part | What | Recommended |
|---|---|---|
| A | **The toolchain**: Go's own compiler and linker, copied under our import path, in every app | Yes |
| B | **Running**: wazero on desktops, the web engine on phones and ur.io | Yes |
| C | **The bridge**: a Go package, `ur`, with small remotes for the process's own device and sidecar | Decided (CO-194) |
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

**A device and sidecar for each process** (CO-194), in a second prototype on the test Mac. wazero ran the Go app of §55.5. Outside, each process had its own stand-in for a device and sidecar, joined to it by a pipe in memory:

| Tried | Result |
|---|---|
| 100 processes at once, each writing and reading its own note over HTTP, 2,000 requests in all | 1.8 s. None wrong, and none saw another's note |
| Stopping all 100 | 2 ms. No device, sidecar or goroutine left |
| Stopping an app in an endless loop | 46 ms, its device and sidecar closed too |
| An app refused permission to publish | its `main()` ended, and its device and sidecar with it |
| 32 MB in and 32 MB out through the app's HTTP | 2.4 s, each byte crossing the pipe twice |
| Size of the Go app | 9.9 MB, where the same kind of app with Go's `net/http` alone is 9.2 MB |
| **The same with the SDK's own `DeviceRemote` linked in** | **61.7 MB, or 13.7 MB compressed**: it brings the whole network engine. Built for the browser's wasm target, since `connect` doesn't build for `wasip1` |
| 40 real SDK devices in one process, none connected | 0.1 MB and 6 or 7 goroutines each, under 1 ms to make, no goroutine left after closing |

A connected device and a real sidecar weren't measured. They are step 2's first numbers (§55.14).

**Following a folder** (CO-193), in the first prototype, with a stand-in for EVS:

- The app followed one folder, kept its files in memory and served them over HTTP at the same time.
- Waiting for two seconds took 0.8 ms of CPU.
- 10,000 writes to 101 files, made at once, reached the app as 101 events, and it ended with the last content.
- A change in another folder never reached it. When its permission was withdrawn, the watch ended with that error and the app kept serving.

### What we have today

- **`Sidecar.ListenTls`** (`tls_component.go:856`) serves a `tls/` name inside the app's process and answers a `net.Listener` of plain HTTP/1.1. TLS ends on the device, with its own key. This is the hard half of CO-189, and it is built.
- **Tool handlers, each with a tier and its checks, in two places.** The root package has the Harness's (`HarnessTool`, 33 types), which every app links: files, git, search, web, mail, calendars, agents, enclaves, connected services. `mcp/` has about 80 more by name, DNS, sockets and TLS among them, but the sdk refuses to link `mcp/`, so phones have none of those.
- **Phones listen only while the app is open; ur.io's pages and the extension never listen** (DESIGN §18.4, "Listen: mail, sockets, TLS"; D-SDK-40).
- **EVS already tells a device when a followed folder changes** (`EvsRepo.Subscribe`, `evs_subscribe.go:329`; DESIGN §11.10): up to 16 folders a subscription, lost hints made up, each change raised once and in order. It names the folder that was touched, not the file, and forgets its place when the process ends.
- **Agents on a person's device have no way to run code** (R-HARN-4, IC-36).
- **Embedding sidecar in the app itself doesn't build.** `connect` fails to compile for `wasip1`, which has no sockets, and the page Worker's sidecar alone is about 58 MB unstripped.
- **Remotes are how our apps already work.** `DeviceRemote` drives a `DeviceLocal` in another process over any connection its dialer returns (`device_rpc_transport.go:74`, in sdk). It keeps changes until the device answers. `NewSidecarRemote` does the same for a sidecar, over the daemon's control socket (`sidecar_remote.go:73`, on sdk's `sidecar` branch).
- **Many devices in one process** already run in our proxy service, as `HostedIncompatible` devices, which share the network's settings and nothing else.
- **A sidecar that lasts minutes** is what a cloud agent has: a child or keyed client marked ephemeral, admitted by a Delegation with fixed tags, its state in memory, and removed at once when it closes (DESIGN §7.7, §7.9).

### Where the design is

DESIGN-COMPUTE.md §58 holds it, each part under the number it had here: 55.3 is 58.3. One part changed at the fold. The entry had App Review asked before the iOS work. The owner decided the same day to "Submit without asking" ([owner decision 1193](DESIGN.md#od-1193)). The edits to other sections are made there. The tests are INTEGRATION.md's [WASM tests](INTEGRATION.md#wasm-1).

### Research

- Go 1.27.5's source: `cmd/dist/buildtool.go` for the copy and its list. Go's release notes for 1.27 mention wasm only for its experimental SIMD packages.
- wazero v1.12.0's README and source. The WASI post on Go's blog (2023-09-13), for `wasip1` having no full sockets.
- Apple's App Review Guidelines, 2.5.2 and 4.7, and Google Play's Device and Network Abuse policy, read 2026-12-24. How they apply to wasm is our reading.
- Let's Encrypt's rate limits, read 2026-12-24.
- The code at 54e4cb6b7, and at 8441617e6 for §55.5.1 (`evs_subscribe.go`, `evs_payload.go:352`, `evs_list.go`). No papers were used, so nothing is filed in factury.

## 6. Git on outside hosts, with the person's own SSH key (CO-191)

### The owner's words

2026-12-23: "Is it possible for the mobile appharness to clone a git repo, make a commit, and push using the bundled tools? also can we prompt the user to set git@<you>.ur.network and <your network name> as the default git credentials, and have a settings section to edit the git credentials and other tool credentials?"

Asked the same day whether agents on a phone should also be able to clone from and push to GitHub and other git hosts, the owner answered: "The user should be able to add their ssh keys as the access to github and others. I want to avoid access tokens" ([owner decision 1146](DESIGN.md#od-1146)).

Asked whether all of a person's devices should use the same key or each its own, the owner chose "One key for all devices (Recommended)" ([owner decision 1147](DESIGN.md#od-1147)).

**Status.** Drafted 2026-12-23, and folded on 2026-12-24 into DESIGN-COMPUTE.md §57, once its core had joined. No app has a screen for it yet, and nobody has cloned or pushed from a phone.

### Where the design is

DESIGN-COMPUTE.md §57 holds it, each part under the number it had here. The edits to other sections are made there. The tests are INTEGRATION.md's [GITH tests](INTEGRATION.md#gith-1). The apps' page, "Git and sign-ins", comes into DESIGN-UI.md with its screens.

### Research

- **GitHub:** [SSH over the HTTPS port](https://docs.github.com/en/authentication/troubleshooting-ssh/using-ssh-over-the-https-port), [its host keys](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints), [deploy keys](https://docs.github.com/en/authentication/connecting-to-github-with-ssh/managing-deploy-keys), [what a network of forks shares](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/working-with-forks/what-happens-to-forks-when-a-repository-is-deleted-or-changes-visibility), [the address of a commit](https://docs.github.com/en/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-email-preferences/setting-your-commit-email-address).
- **GitLab.com:** [settings](https://docs.gitlab.com/user/gitlab_com/): altssh.gitlab.com on 443, and its host keys.
- **Bitbucket:** [port 22 blocked](https://support.atlassian.com/bitbucket-cloud/kb/port-22-is-blocked-on-local-network/) (altssh.bitbucket.org on 443), [the change of its host keys](https://support.atlassian.com/bitbucket-cloud/kb/bitbucket-cloud-ssh-host-key-rotation-faq/).
- **Read on 2026-12-23.** No host was connected to with a key.

## 7. ur.io: "Post-AI Privacy", real screens on the products stack, and five features

Its number was 5 in the design as it was handed over. The text below keeps that design's own numbers; the table at the top of this file says what each is now.

**Status.** Drafted 2026-12-24 and folded on 2026-12-25. The owner has answered the questions put to them. Q-UI-112, 116, 120 and 131 stand on their recommended answers ([owner decision 1302](DESIGN.md#od-1302)), and so does Q-UI-117, whose name is still to be reserved or replaced before the page ships.

### Where the design is

- **The owner's words** are DESIGN-UI.md's UI-138 to UI-181.
- **Parts A and B,** the privacy page and the stack, are in DESIGN-UI.md under "ur.io". The new stack is drawn in [ui-products-slices.html](design/mocks/ui-products-slices.html), each screen in [design/mocks/slices](design/mocks/slices).
- **Parts C to G** are DESIGN-UI.md's "Five features of 2026-12-24": Rules in Burner, Bridge's rows and New enclave, a file found by words in an email, "Done with this login", and a deleted address that bounces at once. DESIGN.md §15.9 and §12.7 and DESIGN-COMPUTE.md §39 have their halves of it.
- **The tests** are INTEGRATION.md's SITE-8 to SITE-10, MAIL-RULE-1, BR-ENC-1, FILE-MAIL-1, FILE-MAIL-2, LOGIN-DONE-1 and BOUNCE-1.

### What we had on 2026-12-24

- **The privacy page** is the legal policy. Its big heading is the document's own title, "Products Privacy Policy", under a badge that says "Legal" (`ur.io/react/src/pages/LegalDoc.jsx` and `ur.io/astro/src/content/Legal.astro`, which also draw the terms and the vulnerability policy). The policy is in English in every language, by design.
- **The stack** has eleven layers. L11, L10 and L9 draw the app. The other eight are plates, and a selected one shows a small abstract picture near its foot, with most of the plate empty. In the site's code it is the `<g class="detail">` of each plate in `ExplodedConnect.jsx`, on `origin/ui-parity/site-products`.

### Alternatives considered

- **Pictures of the real app on the plates.** They can't go wrong by hand, but they blur when tilted, need one for each language and plate size, and freeze prices.
- **Storage's settings (ST3) for the storage slice.** It is real, but it shows settings: where the store is and how much it holds. It shows no file, and fills under half the plate. It is kept at `design/mocks/slices/alternatives/evs-storage.html`.
- **The model picker (T4) for the models.** It shows a free local model and the sealed models' prices, which the callout talks about, but it is a list. The owner chose the harness at work (UI-115). It is kept at `design/mocks/slices/alternatives/tee-picker.html`.
- **Burner's home (B1) for mail.** It shows addresses, but nothing happens on it. It is kept at `design/mocks/slices/alternatives/mail-home.html`.
- **The enclave, TLS edge and harness slices.** Drawn, then taken off with their layers. They are kept in `design/mocks/slices/alternatives/`: `encl-indexer.html`, `tls-bridge.html` and `harn-attached.html`.
- **Moving the policy to another address** and making /privacy a marketing page. The stores and the apps link to /privacy as the policy.

### Research

- Google Play's User Data policy, read 2026-12-24, on labelling a privacy policy. California's law also asks for a clear link with the word "privacy"; its exact wording was confirmed only from a secondary source.
- The app's screens on `origin/ui-parity/android-next`, whose recorded pictures the slices were drawn from. Burner and Storage have none, so mail follows the code and [ui-app.html](design/mocks/ui-app.html).
- No papers were used.

## 8. Private model tiers

Its number was 6 in the design as it was handed over. The text below keeps that design's own numbers.

**Status.** Drafted 2026-12-24, rewritten the same day for CO-198, and folded on 2026-12-25. The owner's questions are decided. Q-PMT-5 and Q-PMT-6 are settled on their recommended answers ([owner decision 1302](DESIGN.md#od-1302)).

### Where the design is

DESIGN-COMPUTE.md §59 holds it, each part under the number it had here: 56.3 is 59.3. The owner's words are CO-202 to CO-207 there. The page is DESIGN-UI.md's T86, and the tests are INTEGRATION.md's [PMT tests](INTEGRATION.md#pmt-1).

### What we had on 2026-12-24

- **Two facts decide privacy, each in its own words.** The label says whose code reads a request: `A1`, `A2`, `AP` or `none` (COMPUTE §4.3). The holder says who has the machine: a custodian, or anonymous (§4.3.1). A person sees "In a TEE at Chutes · AP · anonymous holder".
- **The stricter rule falls on the more private provider.** A run that has read mail may not use Chutes unless an admin sets `anonymous_private` (`infer_tee_placement.go:155` on `sidecar`). engy, with no TEE, may read the same mail after one prompt (CO-34, D-INFER-6).
- **Prompts are for each provider.** `inference:engy`, `inference:saygm`, each `harness:` and each `enclave:` id ask at their first use (§2.8).
- **Nobody we launch with has shown who holds its machines** (§4.4, K-104).

### Research

- Apple's App Review Guidelines, 5.1.2(i), read 2026-12-24: "You must clearly disclose where personal data will be shared with third parties, including with third-party AI, and obtain explicit permission before doing so."
- The code on `origin/sidecar`: `infer_tee_placement.go`, `acl_compute_block.go`, `models_gate.go`, `infer_check_marks.go`.
- COMPUTE §2.8, §4.3 to §4.4, §16.4 and §47.6. No papers were used.

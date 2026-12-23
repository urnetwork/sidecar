# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. It follows that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass".

**Both entries are folded, and nothing here governs the build any more.** The owner asked on 2026-12-23: "Please update the design documents with all ammendemnts and changes". The design is DESIGN-COMPUTE.md §52 and §53, as it was built. What stays here is the evidence behind it: what was measured, what the reviews found, and the sources.

**Where a number went.** §52.1 to §52.9 and §53.1 to §53.11 kept their numbers in DESIGN-COMPUTE.md, so a code comment that names this file and a section, such as "DESIGN-THIRD-PASS §53.4", means DESIGN-COMPUTE.md's section of that number. Two numbers moved: the orders of work (once 52.10 and 53.12) are done or are in the lists of what waits, and the wait first numbered K-141 is K-143, since DESIGN-MCP.md on the main branch had already taken K-141 and K-142.

## Entries

| # | Entry | Owner statements | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181 | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; DESIGN-DETAILS.md 8.2.11; the `sidecar-git` skill | folded |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183 | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §7.9, §12.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15, §42.11 and Appendix K; DESIGN.md §5.9 | folded |

**The rest of the fold.** The changes for long sessions (CO-184, 2026-12-22) had no entry here. The same fold wrote them into DESIGN-COMPUTE.md §7.6, §7.7, §24.5 and §24.6, with [the LONG tests](INTEGRATION.md#long-1).

**What the fold left open:**

- *Not built, or not yet joined.* DESIGN-COMPUTE.md's 52.10 and 53.12 list each part. The largest are `ur jj` with its bench, the executed drop's applier, and the log under the record and the session journal.
- *Two edits not made.* Entry 2's "one fetch of a ref at a time on a device, its result shared", for §13.4, was not built, so §13.4 does not say it. Its text for DESIGN.md §16.7, when a hook answers, goes in with the code that does it.
- *Tests with no entry in INTEGRATION.md.* MANY-1 (200 agents, one log), MANY-3 (one slow disk write) and MANY-12 (closed runs freed) have tests on branches not yet joined. MANY-13 (200 agents on one desktop for 10 minutes, no call failing for a device limit, shared waits under 100 ms at p95, text still streaming; on a machine of its own) has no test.
- *The owner's decision list.* CO-180 to CO-184 are not yet entered as numbered owner decisions in design/source/owner/DECISIONS.md. The next records fold does that, as it did for CO-133 to CO-140.
- *The recommended answers.* The owner has not confirmed them one by one. Appendix G.2 of DESIGN-COMPUTE.md lists them.

## 1. jj beside git, and one packed store per repo (CO-180)

Folded on 2026-12-23 in commit ca036cb1a. See DESIGN-COMPUTE.md §52 and [the JJ tests](INTEGRATION.md#jj-1) in INTEGRATION.md §10.10. <a id="jj-1"></a><a id="jj-2"></a><a id="jj-3"></a><a id="jj-4"></a><a id="jj-5"></a><a id="jj-6"></a><a id="jj-7"></a><a id="jj-8"></a><a id="jj-9"></a><a id="jj-10"></a><a id="jj-11"></a><a id="jj-12"></a>

### Measured before it was built (2026-12-22)

On an Apple silicon Mac (APFS, 4 KiB blocks) with git 2.56.1 and jj 0.48.0, the current release. "This repo" is a copy of the `sidecar` branch at d0761af59: 10,948 commits, 73,943 objects, 11,731 files, 232 MB checked out. Sizes are `du`'s, on disk.

**One clone's history:**

| Store | This repo | ripgrep (2,381 commits) |
|---|---|---|
| Stock git, packed | 165 MB | 7.6 MB |
| jj clone: `.git` + `.jj` | 172 + 1.8 MB | not measured |
| Every object loose, as `ur git` keeps them | **1.7 GB** | **77 MB** |
| `ur git --sparse`, before any file is checked out (estimate) | 962 MB | 58 MB |
| Stock git, `--filter=blob:none` | 95 MB with the tip checked out | not measured |
| A git clone borrowing a packed repository on the same disk | **2.3 MB** | not measured |
| The same clone with jj added | **2.3 + 1.8 MB** | not measured |

- The loose rows are stock git's `unpack-objects` at zlib level 6, the format git_objects.go writes. `ur git` itself was not run.
- The sparse row adds the loose trees and commits to one 4 KiB block for each deferred blob, since the promisor table keeps one small file per blob (git_promisor.go). For this repo that table alone is 164 MB.
- Counted in bytes, as §7.5's cap counts, this repo's loose objects are 1.59 GB. That is over the 1 GiB desktop cap. The sparse form is about 710 MB, over a phone's 256 MiB.

**Several agents on one repo:**

| Setup | Added per agent |
|---|---|
| `ur git`, a copy each (§34.8), by calculation | 1.7 GB + 232 MB of files |
| Stock git, a clone each | 165 MB + 232 MB of files |
| git worktree on a shared store | about 2 MB + 232 MB of files |
| jj workspace on a shared store | under 1 MB + 232 MB of files |
| Either one, its files copied by APFS clonefile | about 2 MB or less, plus the files the agent changes |

The clonefile copy moved the disk's used space by 7 MB, with other work running on the machine, so the true cost is at most about that.

**Our own code can pack this well.** For devices with no system git, a test program packed ripgrep's 14,534 objects with evs_git_delta.go's encoder and git's default rule. Stock git's `index-pack --strict` and `fsck` passed the result.

| Packer | Pack size | Time |
|---|---|---|
| Stock git, 10 tries per object | 3.7 MB | not timed |
| Our encoder, 10 tries | 4.0 MB | 5.2 s |
| Our encoder, 4 tries | 4.3 MB | 2.4 s |

It held every object in memory, which a phone can't, and was not run on this repo's larger history.

**What jj's automatic snapshots cost.** 100 edits to one file, each followed by `jj status`, added 19 MB, against 1.6 MB for git with a commit every 10 edits. `jj util gc` brought `.git` back to its cloned size in 2.5 s. `.jj` did not shrink, and jj's docs say its own structures have no repacking yet.

**Concurrency.** Five workspaces on one store made 20 commits each at once. All 100 were kept, git's connectivity check was clean, and the run took 11 s. Its `.jj` reached 22 MB, more than ripgrep's whole history.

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

### What jj brings, and what it lacks

| For agents | Against |
|---|---|
| `jj undo` and an operation log: any step can be taken back | Models have seen far more git; no head-to-head measurement of agents was found |
| Work is never uncommitted, so less is lost (§36's aim) | **It commits what you did not ask for:** a new untracked `.env.test-secret` was in the store after `jj status` |
| Conflicts are recorded in the commit, so a rebase never stops halfway | A conflicted commit can't be pushed, and git tools misread one |
| Workspaces share one store, with no lock to wait on | jj documents possible corruption with the git backend on network and synced file systems |
| Stable change ids across amends and rebases | Each amend after a push is a forced push |

jj also has no git-lfs, `.gitattributes`, hooks, submodules or partial clone. It runs the system git to fetch, push and collect garbage. It is before 1.0, releases about monthly and lists breaking changes in each release.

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

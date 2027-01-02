# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. It follows that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass". What comes after the first release is in [DESIGN-POST.md](DESIGN-POST.md).

**Entries 1 and 2 are folded, and their text here no longer governs the build.** The owner asked on 2026-12-23: "Please update the design documents with all ammendemnts and changes". The design is DESIGN-COMPUTE.md §52 and §53, as it was built. What stays here is the evidence behind it: what was measured, what the reviews found, and the sources.

**Entry 3 is folded.** Its opening check and the detector behind it (54.2 and 54.4) run before launch (CO-186). They are DESIGN-COMPUTE.md §54 as they were built. The rest, openings in every measurement, drafts from failed runs and a first skill for a library, was folded on 2026-12-25, once the owner had answered its questions. It is built too ([owner decision 1353](DESIGN.md#od-1353)).

**Entry 4 is folded.** It is tuning in the app. The design is DESIGN-COMPUTE.md §55. It is built, in the core, `ur` and every app. Its 48 tasks are in `bench/tuning`. How a result that someone sends in is checked (55.8) rests on a simulation with made-up runs.

**Entry 5 is folded.** It reverses Q-GW-4: a person may connect their own provider API keys ([owner decision 1136](DESIGN.md#od-1136)). The design is DESIGN-COMPUTE.md §56. It is built, in the core, `ur provider-key` and every app.

**Go apps, a second entry numbered 4, is folded, and its text here no longer governs the build.** The owner added it on 2026-12-24, beside the work on the entry on tuning. Its handoff note had it wait for the third pass. The same day the owner decided that it is part of this release: "include go apps in the release" ([owner decision 1192](DESIGN.md#od-1192)). The design is DESIGN-COMPUTE.md §58, and it is built. Name it "Go apps" and not "entry 4", since that is tuning's number too.

**The owner's design of 2026-12-24 is folded, and its text here no longer governs the build.** The owner handed it over on 2026-12-25: "There is a design change, here is the handoff", and "please incororate and fully implement" ([owner decision 1301](DESIGN.md#od-1301)). It changed Go apps and added two entries, which it numbered 5 and 6. They are entries 7 and 8 here, since those numbers were taken:

- *Go apps* (its entry 4): each run gets a device and a sidecar of its own, and a Go app can follow a folder. DESIGN-COMPUTE.md §58 has it.
- *Entry 7* (its entry 5): ur.io's "Post-AI Privacy", the products page's screens, and five features of the apps. DESIGN-UI.md has them, under "ur.io" and "Five features of 2026-12-24".
- *Entry 8* (its entry 6): the privacy tiers. DESIGN-COMPUTE.md §59 has them.

All of it is built. The tiers, the privacy page's heading and Go apps' new bridge are part of the first release ([owner decision 1303](DESIGN.md#od-1303)).

**The owner's answers of 2026-12-24 to every question that was left are folded too.** They came on 2026-12-25 as another change of the design with its handoff notes ([owner decision 1351](DESIGN.md#od-1351)). Six differ from what stood here or was built:

- `ur jj` is built now, and the bench only says which models get it (Q-JJ-4).
- New files enter jj's snapshots for everybody, agents included (Q-JJ-5).
- The sealed mirror is trimmed without being measured first (Q-JJ-9).
- The Go compiler is inside `ur`, not beside it (Q-WASM-9).
- A Go app is told of its own changes, marked as its own (Q-WASM-10).
- A person compares the products page's screens with the app before each release, and no build check does (Q-UI-116).

The other answers are the recommended ones.

**Its numbers changed at the fold, since the old ones mean other work here:**

| In the design as it was handed over, in its handoff notes and in `design/mocks` | In the other documents |
|---|---|
| CO-193 to CO-201 | CO-199 to CO-207 |
| CO-202, the last answers on the tiers | CO-208 |
| CO-203 and CO-204, those on Go apps | CO-209 and CO-210 |
| CO-205, on skills | CO-211 |
| CO-206, on many agents | CO-212 |
| CO-207, on jj | CO-213 |
| UI-112 to UI-155 | UI-138 to UI-181 |
| UI-156 and UI-157, on the products page | UI-191 and UI-192 |
| Q-UI-112 to Q-UI-133 | Q-UI-139 to Q-UI-160 |
| D-UI-S1 to D-UI-S10 | D-UI-159 to D-UI-168 |
| T73, the page of the tiers | T86 |
| §55, Go apps | §58 |
| §56, the tiers | §59 |
| Its numbers for R-WASM, D-WASM, Q-WASM, D-PMT, Q-PMT and the tests | the same |

**Entries 9 and 10 are folded, and their text here no longer governs the build.** They are a private library of skills, DESIGN-COMPUTE.md §60, and `ur bash`, §61. The owner asked for both on 2026-12-28: "Fully implement the new sections added here in DESIGN-THIRD-PASS.md" (CO-245). They stand there as they were built, and what was tried for them stays here. The apps' screens are being built (2026-12-29).

**Entry 6 is folded.** It is git on hosts outside URnetwork, with the person's own SSH key. The design is DESIGN-COMPUTE.md §57. It is built, in the core, `ur` and every app.

**Entries 11 to 23 hold what the owner decided from 29 to 31 December 2026.** They are short: the owner's words, what they mean, and where each part stands. The full design of a part goes into DESIGN-COMPUTE.md with its code, so most of it isn't there yet. Three words say where the code is, as of 2026-12-31:

- *on `sidecar`*: it is on this branch.
- *on a branch*: it is written on a branch of its own, and not on `sidecar` yet. Where its tests haven't run, the entry says so.
- *designed*: no code yet.

Under "The owner's words", what stands in quotation marks is theirs letter for letter, slips of typing too, and […] marks what was left out. Where they answered a question, the entry says what was asked.

**Numbers taken outside this file.** CO-192 is `ur`'s releases. Entry 9 takes §60, CO-214 to CO-227, CO-237, CO-247 (the local model's text), CO-249 to CO-253. Entry 10 takes §61, CO-228 to CO-236, CO-238 to CO-246, CO-248 (its commands against the real ones), CO-254 and CO-256 (`ifconfig`) and CO-257 (help for every command, plain `ur` as help alone, `ur harness` with a prompt, and a shell to type in). The owner's decisions from 29 to 31 December 2026 are in entries 11 to 23. Those entries take no section of their own. They go into the sections that are there, some as a new subsection.

| Entry | Numbers |
|---|---|
| 11 | CO-255, CO-259, CO-260, CO-263, CO-266, CO-271, CO-272, CO-274, CO-282, CO-285 to CO-288, CO-290, CO-304 |
| 12 | CO-275, CO-281, CO-283, CO-284 |
| 13 | CO-294 |
| 14 | CO-261, CO-264, CO-267, CO-269, CO-278, CO-280, CO-289, CO-302, CO-303 |
| 15 | CO-268 |
| 16 | CO-273, CO-276, CO-279, CO-292. CO-300 is given out, and is written when it is built |
| 17 | CO-298, CO-299, CO-301 |
| 18 | CO-296, CO-297 |
| 19 | CO-270, CO-291 |
| 20 | CO-277 |
| 21 | CO-262 |
| 22 | CO-265, CO-295 |
| 23 | CO-258. CO-293 is given out, and is written when it is built on all three systems |

The next free numbers are §62 and CO-305.

**Where a number went.** §52.1 to §52.9 and §53.1 to §53.11 kept their numbers in DESIGN-COMPUTE.md, so a code comment that names this file and a section, such as "DESIGN-THIRD-PASS §53.4", means DESIGN-COMPUTE.md's section of that number. Two numbers moved: the orders of work (once 52.10 and 53.12) are done or are in the lists of what waits, and the wait first numbered K-141 is K-143, since DESIGN-MCP.md on the main branch had already taken K-141 and K-142. Two owner statements moved as well, since entry 3's were published first: CO-187 (long sessions) was CO-184, and CO-188 (the standing answer) was CO-185, so a commit from before 2026-12-23's merge may name them by the old number.

## Entries

| # | Entry | Owner statements | Date | Changes | Status |
|---|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181, and CO-207 as it numbers it (CO-213 since the fold) | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; DESIGN-DETAILS.md 8.2.11; the `sidecar-git` skill | folded |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183, and CO-206 as it numbers it (CO-212) | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §7.9, §12.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15, §42.11 and Appendix K; DESIGN.md §5.9 | folded |
| 3 | [Skills: opened, and helping](#3-skills-opened-and-helping-co-184) | CO-184, CO-185, CO-186, and CO-205 as it numbers it (CO-211) | 2026-12-23 | DESIGN-COMPUTE.md: a new §54, and edits to §18, §18.1, §20.9, §31.4, §31.10, §31.14.1 and §41.19; DESIGN.md §16.7; DESIGN-UI.md T51 and T53; INTEGRATION.md's TMPL-15 and HIMP-7. For the implementer: [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) | folded |
| 4 | [Tuning in the app](#4-tuning-in-the-app-co-189) | CO-189, with owner decisions 1136 and 1137 | 2026-12-23 | DESIGN-COMPUTE.md: a new §55, and edits to §2.4 (IC-44), §18.1, §28.6, §31.2, §31.4 and §31.14.1; INTEGRATION.md's TUNE tests; DESIGN-UI.md T49 and a new screen | folded |
| 5 | [Your own provider keys](#5-your-own-provider-keys-co-190) | CO-190 (owner decision 1136) | 2026-12-23 | DESIGN-COMPUTE.md: a new §56, and edits to the non-goals, §2.8, §6.3, §6.4, §8.12 (Q-GW-4), §9.13, §15.1, §16.4, §30.8, §30.10, §40.13, §46, §47.5 and §47.6; DESIGN-UI.md A6, T4, T7 and T49; the security page and the Bot page of the site | folded |
| 4 | [Go apps: built and run on every app](#4-go-apps-built-and-run-on-every-app-co-187) | CO-187 to CO-195, CO-203 and CO-204 as it numbers them (CO-193 to CO-201, CO-209 and CO-210 since the fold) | 2026-12-24 | DESIGN-COMPUTE.md: a new §58, and edits to §2.4, §7.8, §15.1, §15.2, §20.9 and §42.7; DESIGN.md §4, §13.7, §16, §18.4, §18.8 and §18.10; DESIGN-UI.md; INTEGRATION.md. For the implementer: [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md) | folded |
| 6 | [Git on outside hosts, with the person's own SSH key](#6-git-on-outside-hosts-with-the-persons-own-ssh-key-co-191) | CO-191, with owner decisions 1146, 1147 and 1157 | 2026-12-23 | DESIGN-COMPUTE.md: a new §57, and edits to §13.5, §13.11, §16.3 and §16.4; DESIGN.md §2.6, §2.8, §11.11 and §16.8; INTEGRATION.md's GITH tests; DESIGN-UI.md's page "Git and sign-ins" is still to come | folded |
| 7 | [ur.io: "Post-AI Privacy", real screens on the products stack, and five features](#7-urio-post-ai-privacy-real-screens-on-the-products-stack-and-five-features) | UI-112 to UI-157 as it numbers them (UI-138 to UI-181, UI-191 and UI-192 since the fold) | 2026-12-24 | DESIGN-UI.md: "ur.io", "Five features of 2026-12-24", and T1, T3, T43, T46, B6, B18, B25, BR1 and BR2; DESIGN-COMPUTE.md §39.8, §39.11 and §39.12; DESIGN.md §3.7, §12.7 and §15.9; INTEGRATION.md. For the implementer: [SITE-SLICES-HANDOFF.md](SITE-SLICES-HANDOFF.md) | folded |
| 8 | [Private model tiers](#8-private-model-tiers) | CO-196 to CO-202 as it numbers them (CO-202 to CO-208 since the fold) | 2026-12-24 | DESIGN-COMPUTE.md: a new §59, and edits to §2.8, §4.3, §5.4, §6.4, §7.12, §11.7, §16.4, §21.6, §23.5 and §47.6; DESIGN-UI.md's T86 and the pills; INTEGRATION.md's PMT tests. For the implementer: [MODEL-TIERS-HANDOFF.md](MODEL-TIERS-HANDOFF.md) | folded |
| 9 | [A private library of skills, and practice tasks that make skills better](#9-a-private-library-of-skills-and-practice-tasks-that-make-skills-better-co-214) | CO-214 to CO-227 | 2026-12-28 | DESIGN-COMPUTE.md: a new §60, and edits to §2.3, §18.1, §20.10, §41.19, §43.6, §43.9 and §54.6; DESIGN.md §11.12 and §16.5; DESIGN-UI.md; `build/all/run.sh`; the api | drafted, every question decided; part of the first release |
| 10 | [`ur bash`: a shell of our own commands, over all of EVS](#10-ur-bash-a-shell-of-our-own-commands-over-all-of-evs-co-228) | CO-228 to CO-236, CO-238 to CO-245 | 2026-12-28 | DESIGN-COMPUTE.md: a new §61, and edits to R-CCTX-6, R-HARN-4, IC-36, §7.5, §15.1, §20.10, §32.4, §37.16 and §42.7; the core skill | drafted, every question decided; part of the first release |
| 11 | [Local models, and our own build of their engine](#11-local-models-and-our-own-build-of-their-engine-co-255) | CO-255, CO-259, CO-260, CO-263, CO-266, CO-271, CO-272, CO-274, CO-282, CO-285 to CO-288, CO-290, CO-304 | 2026-12-29 to 31 | DESIGN-COMPUTE.md §6.5, §40 (Q-PICK-14) and §60.7a | decided; on branches |
| 12 | [Local models on ur.io, by our own engine](#12-local-models-on-urio-by-our-own-engine-co-275) | CO-275, CO-281, CO-283, CO-284 | 2026-12-30 | DESIGN-COMPUTE.md §6.5, "In the browser"; INTEGRATION.md's SITE-2 and SCOPE-15 | decided, for after the first release; a trial is running |
| 13 | [Several sessions at once on one local model](#13-several-sessions-at-once-on-one-local-model-co-294) | CO-294 | 2026-12-30 | DESIGN-COMPUTE.md §6.5 and Appendix K (K-11) | decided; its first two pieces on a branch |
| 14 | [Tools that take the work, and show what they did](#14-tools-that-take-the-work-and-show-what-they-did-co-261) | CO-261, CO-264, CO-267, CO-269, CO-278, CO-280, CO-289, CO-302, CO-303 | 2026-12-29 to 31 | [TOOLSTYLE.md](TOOLSTYLE.md); DESIGN-COMPUTE.md §31.5, §32, §34.12, §61.2, §61.4 and §61.7; DESIGN-UI.md | decided; the rules on `sidecar`, most of the code on branches |
| 15 | [The tools first, and a test for every failure](#15-the-tools-first-and-a-test-for-every-failure-co-268) | CO-268, CO-269, and the rule on root-cause tests, which has no number | 2026-12-30 | DESIGN-COMPUTE.md §31.4 and §60.7a; TOOLSTYLE.md rule 16; CODESTYLE.md in `connect` | decided; the work goes by it |
| 16 | [Git and repositories in an agent's hands](#16-git-and-repositories-in-an-agents-hands-co-273) | CO-273, CO-276, CO-279, CO-292; CO-300, to be written when it is built | 2026-12-30 | DESIGN-COMPUTE.md §16.3, §31.5, §57.3, §61.2, §61.3 and §61.7; DESIGN.md §11.11, by design/source | decided; on branches |
| 17 | [Commands that wait for the person, and runs that nobody watches](#17-commands-that-wait-for-the-person-and-runs-that-nobody-watches-co-301) | CO-298, CO-299, CO-301 | 2026-12-30 | DESIGN-COMPUTE.md §29.10, §33.5, §33.8, §33.16, §34.6, §61.5, §61.7 and Appendix K | decided; on branches, not tested yet |
| 18 | [Mail that an agent sends](#18-mail-that-an-agent-sends-co-296) | CO-296, CO-297 | 2026-12-30 | DESIGN-COMPUTE.md §7.12, §23.4, §34.6, §61.4 and Appendix K; DESIGN.md §16.5, §16.6 and §16.8, by design/source | decided; on a branch |
| 19 | [`ur calc` and `curl`](#19-ur-calc-and-curl-co-270) | CO-270, CO-291 | 2026-12-30 | DESIGN-COMPUTE.md §61.4 and a new §22.14 | decided; on branches |
| 20 | [A Go app opens a file by its path](#20-a-go-app-opens-a-file-by-its-path-co-277) | CO-277 | 2026-12-30 | DESIGN-COMPUTE.md §31.5 and §58.5 | decided; on a branch |
| 21 | [How agents and people use a tool that Bot put online](#21-how-agents-and-people-use-a-tool-that-bot-put-online-co-262) | CO-262 | 2026-12-29 | DESIGN-COMPUTE.md §25.4; DESIGN.md, by design/source | decided, part of the first release; the first parts are written |
| 22 | [The network's language and time zone](#22-the-networks-language-and-time-zone-co-265) | CO-265, CO-295 | 2026-12-29 to 30 | DESIGN-COMPUTE.md §6.5, §31.5, §33.8, §41.9 and §61.4; DESIGN-UI.md A10 | decided; on branches |
| 23 | [The tunnel's helper](#23-the-tunnels-helper-co-258) | CO-258 (owner decisions 1718 to 1722); CO-293, to be written when it is built on all three systems | 2026-12-29 | DESIGN.md §17.11.1; DESIGN-COMPUTE.md §38.7, §38.8 and §38.12 to §38.16; [TUN.md](TUN.md) | on `sidecar`, not reviewed yet |

**The rest of the fold of entries 1 and 2.** The changes for long sessions (CO-187, 2026-12-22) had no entry here. The same fold wrote them into DESIGN-COMPUTE.md §7.6, §7.7, §24.5 and §24.6, with [the LONG tests](INTEGRATION.md#long-1).

**What the fold left open:**

- *Not built.* Three savings of 53.4, 53.5 and 53.7, which matter with very many agents on one device: a checkout on several threads, one limit for the scans of all agents, and one fetch of a ref at a time with its result shared. So §13.4 does not name the last. DESIGN-COMPUTE.md's 52.10 and 53.12 have what else is open.
- *A test in part, and one that hasn't run.* MANY-1 (200 agents, one log) holds for the log alone. Its test of 200 agents recording tool calls comes with the record's code. MANY-13 (200 agents on one desktop for 10 minutes, no call failing for a device limit, shared waits under 100 ms at p95, text still streaming) runs on a machine of its own.

- *The recommended answers.* The owner accepted them together on 2026-12-23 (CO-188), and answered each by itself a day later (CO-212, CO-213).
- *One change of the design at the fold.* This file had an executed drop erase from the shared git store. A drop is made only on file-mode refs, which the store does not hold, so §52.2 and JJ-4 say that the store is left alone. The owner decided on 2026-12-25 that it stays that way (DESIGN.md owner decision 1373). A redaction leaves git history alone too (§37.10).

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

**Status.** Drafted 2026-12-23. CO-186 decides Q-SKO-1: part B, with 54.2's detector, is built and run before launch. It was built on 2026-12-24 and is folded as [DESIGN-COMPUTE.md §54](DESIGN-COMPUTE.md#54-skills-opened-and-helping). Parts A, C and D were folded on 2026-12-25 (CO-205, which is CO-211 there). The implementer's note is [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md).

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
- **Its worker** (`program_template_eval_run.go`) places a skill where the harness looks for it, never in the prompt, where it would always count as read.
- **Drafts** are written without knowing which runs failed (D-HIMP-5). The option the owner approved (Q-HIMP-5) hides the tests. Hiding the results too is the design's wording.
- **Our own 14 skills** are tested for their names, lengths and commands (§18), never for whether a model opens them. By our reading, not a measurement, several descriptions list features where a person would name a goal. `sidecar-enclaves`: "Read for enclave data and egress rules, Harness agent controls, and lifecycle decisions reserved for the person."
- **"Every session loads" the core `sidecar` skill** (§20.9) is certain only in sidecar's Harness, which puts it in the prompt. In an attached harness the model has to open it. The startup message that says "Read sidecar first" is written for Codex.

### To become DESIGN-COMPUTE.md §54

#### 54.1 Requirements

Folded: DESIGN-COMPUTE.md §54.1 has all six.

#### 54.2 What counts as an opening

Folded on 2026-12-24: [DESIGN-COMPUTE.md §54.2](DESIGN-COMPUTE.md#542-what-counts-as-an-opening), as built. Codex is judged by its own rollout file and not by "a command that completes", and the answer's text decides in every harness. `ur skills read` is built since 2026-12-29.

Rule files such as AGENTS.md and CLAUDE.md are always read and have no rate, which matters for part A.

#### 54.3 Part A: openings in every measurement

Folded on 2026-12-25: [DESIGN-COMPUTE.md §54.3](DESIGN-COMPUTE.md#543-openings-in-every-measurement).

#### 54.4 Part B: the opening check on our own skills

Folded on 2026-12-24: [DESIGN-COMPUTE.md §54.4](DESIGN-COMPUTE.md#544-the-opening-check-on-our-own-skills), as built. No pair has been run in full yet. By the check's own measure all six pairs would cost about $88, where this entry had guessed $177.

#### 54.5 Part C: drafts that learn from failures

Folded on 2026-12-25: [DESIGN-COMPUTE.md §54.5](DESIGN-COMPUTE.md#545-drafts-that-learn-from-failures).

#### 54.6 Part D: "Teach your agents this library"

Folded on 2026-12-25: [DESIGN-COMPUTE.md §54.6](DESIGN-COMPUTE.md#546-teach-your-agents-this-library).

#### 54.7 Alternatives considered

Those of the opening check are in DESIGN-COMPUTE.md §54.7.

| Alternative | Why not |
|---|---|
| The paper's long-term notes | No measurable gain, for $11 to $32 more a tuning run (p. 14). WikiSkill (arXiv 2608.27454) reports the opposite on other tasks, so the bench's search record stays as it is and doesn't grow into one |
| acumen's code | MIT, but built around Python packages and exact-match answers. Our checkers run tests. Its way of detecting an opening was the start of ours, which reads the answer and not the command |
| Ten rounds of tuning | Most of the gain came in the first, and 86% to 98% of the cost is measuring (p. 14) |

#### 54.8 Decisions proposed

Folded: DESIGN-COMPUTE.md §54.8 has D-SKO-1 to D-SKO-7.

#### 54.9 Questions

Folded. The owner decided every one (CO-205 here, CO-211 in DESIGN-COMPUTE.md §54.9).

#### 54.10 Risks

Folded: DESIGN-COMPUTE.md §54.10.

#### 54.11 Order

1. **The opening check** (54.4), before launch (Q-SKO-1). Built and folded.
2. **Openings in the eval suite and the bench** (54.3), with the worker that places a skill.
3. **Drafts from failures** (54.5).
4. **A first skill for a library** (54.6).

### Changes to the current text

All are made: those of the opening check on 2026-12-24, the others on 2026-12-25.

### Tests

All are in INTEGRATION.md, [SKO-1](INTEGRATION.md#sko-1) to [SKO-9](INTEGRATION.md#sko-9). SKO-1, SKO-4 and SKO-5 gate the opening check, before launch (Q-SKO-1). The others gate the parts they test.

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

**Status.** Drafted 2026-12-23, and folded on 2026-12-24 into DESIGN-COMPUTE.md §55, once its core had joined. Every app has its screens. No real tuning has been run.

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

**Status.** Drafted 2026-12-23, and folded on 2026-12-24 into DESIGN-COMPUTE.md §56, once its core and `ur provider-key` had joined. Every app has its screens.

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

CO-203 and CO-204, the last answers, are CO-209 and CO-210 in DESIGN-COMPUTE.md, word for word.

**Status.** Drafted 2026-12-24, and folded the same day into DESIGN-COMPUTE.md §58. It is part of this release: "include go apps in the release" ([owner decision 1192](DESIGN.md#od-1192)). CO-188 decides that every app builds and runs, and CO-190 that the app sets itself up through a bridge. CO-191 decides Q-WASM-1, and CO-192 decides Q-WASM-2 to Q-WASM-6. Amended the same day for CO-193 (a Go app can follow a folder) and CO-194 (each run has a device and a sidecar of its own), and folded again on 2026-12-25. CO-195 decides Q-WASM-13. CO-203 and CO-204 decide the rest. No question is open. The implementer's note is [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md).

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

**Status.** Drafted 2026-12-24 and folded on 2026-12-25. The owner has answered every question.

### Where the design is

- **The owner's words** are DESIGN-UI.md's UI-138 to UI-181, UI-191 and UI-192.
- **Parts A and B,** the privacy page and the stack, are in DESIGN-UI.md under "ur.io". The new stack is drawn in [ui-products-slices.html](design/mocks/ui-products-slices.html), each screen in [design/mocks/slices](design/mocks/slices).
- **Parts C to G** are DESIGN-UI.md's "Five features of 2026-12-24": Rules in Burner, Bridge's rows and New enclave, a file found by words in an email, "Done with this login", and a deleted address that bounces at once. DESIGN.md §15.9 and §12.7 and DESIGN-COMPUTE.md §39 have their halves of it.
- **The tests** are INTEGRATION.md's SITE-8 to SITE-10, MAIL-RULE-1, BR-ENC-1, FILE-MAIL-1, FILE-MAIL-2, LOGIN-DONE-1 and BOUNCE-1.

### What we had on 2026-12-24

- **The privacy page** is the legal policy. Its big heading is the document's own title, "Products Privacy Policy", under a badge that says "Legal" (`ur.io/react/src/pages/LegalDoc.jsx` and `ur.io/astro/src/content/Legal.astro`, which also draw the terms and the vulnerability policy). The policy is in English in every language, by design.
- **The stack** has eleven layers. L11, L10 and L9 draw the app. The other eight are plates, and a selected one shows a small abstract picture near its foot, with most of the plate empty. In the site's code it is the `<g class="detail">` of each plate in `ExplodedConnect.jsx`.

### Alternatives considered

- **Pictures of the real app on the plates.** They can't go wrong by hand, but they blur when tilted, need one for each language and plate size, and freeze prices.
- **Storage's settings (ST3) for the storage slice.** It is real, but it shows settings: where the store is and how much it holds. It shows no file, and fills under half the plate. It is kept at `design/mocks/slices/alternatives/evs-storage.html`.
- **The model picker (T4) for the models.** It shows a free local model and the sealed models' prices, which the callout talks about, but it is a list. The owner chose the harness at work (UI-115). It is kept at `design/mocks/slices/alternatives/tee-picker.html`.
- **Burner's home (B1) for mail.** It shows addresses, but nothing happens on it. It is kept at `design/mocks/slices/alternatives/mail-home.html`.
- **The enclave, TLS edge and harness slices.** Drawn, then taken off with their layers. They are kept in `design/mocks/slices/alternatives/`: `encl-indexer.html`, `tls-bridge.html` and `harn-attached.html`.
- **Moving the policy to another address** and making /privacy a marketing page. The stores and the apps link to /privacy as the policy.

### Research

- Google Play's User Data policy, read 2026-12-24, on labelling a privacy policy. California's law also asks for a clear link with the word "privacy"; its exact wording was confirmed only from a secondary source.
- The Android app's screens, whose recorded pictures the slices were drawn from. Burner and Storage have none, so mail follows the code and [ui-app.html](design/mocks/ui-app.html).
- No papers were used.

## 8. Private model tiers

Its number was 6 in the design as it was handed over. The text below keeps that design's own numbers.

**Status.** Drafted 2026-12-24, rewritten the same day for CO-198, and folded on 2026-12-25. Every question is decided.

### Where the design is

DESIGN-COMPUTE.md §59 holds it, each part under the number it had here: 56.3 is 59.3. The owner's words are CO-202 to CO-208 there. The page is DESIGN-UI.md's T86, and the tests are INTEGRATION.md's [PMT tests](INTEGRATION.md#pmt-1).

### What we had on 2026-12-24

- **Two facts decide privacy, each in its own words.** The label says whose code reads a request: `A1`, `A2`, `AP` or `none` (COMPUTE §4.3). The holder says who has the machine: a custodian, or anonymous (§4.3.1). A person sees "In a TEE at Chutes · AP · anonymous holder".
- **The stricter rule falls on the more private provider.** A run that has read mail may not use Chutes unless an admin sets `anonymous_private` (`infer_tee_placement.go:155` on `sidecar`). engy, with no TEE, may read the same mail after one prompt (CO-34, D-INFER-6).
- **Prompts are for each provider.** `inference:engy`, `inference:saygm`, each `harness:` and each `enclave:` id ask at their first use (§2.8).
- **Nobody we launch with has shown who holds its machines** (§4.4, K-104).

### Research

- Apple's App Review Guidelines, 5.1.2(i), read 2026-12-24: "You must clearly disclose where personal data will be shared with third parties, including with third-party AI, and obtain explicit permission before doing so."
- The code: `infer_tee_placement.go`, `acl_compute_block.go`, `models_gate.go`, `infer_check_marks.go`.
- COMPUTE §2.8, §4.3 to §4.4, §16.4 and §47.6. No papers were used.

## 9. A private library of skills, and practice tasks that make skills better (CO-214)

### The owner's words

> CO-214: "We need to research how to include the research from `https://arxiv.org/abs/2609.33772` and `https://github.com/NVlabs/Skill2Env` into our skill deployment, so that our curated skills are as good as they can be." (2026-12-28)

> CO-215: "We should generally just integrate skillhub" (2026-12-28)

> CO-216: "also if the method can be applied in sidecar, that would be useful to know" (2026-12-28)

> CO-217: "if this is integrated into sidecar, we need to make sure it's private. we may have to reimplement the tooling into sidecar to make it private" (2026-12-28)

> CO-218: "i propose we should use a special dir or repo in evs to store the skill index and skills so that search works fast" (2026-12-28)

> CO-219: "build/all/run.sh  needs to build the skillhub index and package so that we can release a new version via the api. the apps should use the api to download the skill pack and check for updates" (2026-12-28)

> CO-220: Answered one at a time (2026-12-28): Q-SKL-6 "Beside it, read-only (Recommended)"; Q-SKL-1 "All that pass the scanners"; Q-SKL-7 "Like our own skills"; Q-SKL-8 "Always the newest"; Q-SKL-9 "Yes, hold big jumps (Recommended)"; Q-SKL-2 "On from the first release"; Q-SKL-3 "Any tier the person allows"; Q-SKL-4 "can you please use my openai subscription for this"; Q-SKL-5 "All three at launch"

> CO-221: "You can run the evaluations locally now" (2026-12-28)

> CO-222: "if skillhub works, turning on skill hub should be set per session and let any session pull in skills as needed to improve output" (2026-12-28)

> CO-223: "we should have a `ur skillhub` command to search skillhub and get skills that the sessions can use" (2026-12-28)

> CO-224: "does it make sense for us to tune a skill that gets bundled into every session on how to use the bundled `ur` commands optimally? would it help to benchmark that skill here?" (2026-12-28), then "yes please", answering "Want me to draft the 200-word text, write a fresh set of harder tasks, and run both on your OpenAI plan once the current rounds finish?"

> CO-225: "the skill should cover all the bundled ur commands, like search, git, tls edge, mail, go apps, etc" (2026-12-28)

> CO-226: "also it should provide a mapping from a model trained with bash to our bundled commands" (2026-12-28)

> CO-227: "should our bundled `ur rg` also have a compatibility front end `ur grep` ?" (2026-12-28)

> CO-237: "the bundled session skill text should explain how to map a git repo to an evs dir in bash" (2026-12-28)

> CO-249: "agree with teh general direction of moving work into the tools rather than asking the model to do it" (2026-12-29)

> CO-250: "we should let the model know the ur commands are way cheaper and faster than any other way"; "we must assume the ur commands are the cheapest option" (2026-12-29)

> CO-251: "the user time is much more valuable" (2026-12-29)

> CO-252: "we must follow internet enigeering culture and be flexible in what each tool can accept and precise in what they output" (2026-12-29)

> CO-253: "all paths, ids, etc need to be standardized across the tools and output the same" (2026-12-29)

**Status.** Drafted 2026-12-28. No code is changed and nothing paid has run. The owner has decided every question (CO-220), six of them against the recommendation: Q-SKL-1, 2, 3, 5, 7 and 8. All three parts are in sidecar's first release.

### Summary

**SkillHub becomes a library that agents search on the device, and the way NVIDIA makes practice tasks is rebuilt inside sidecar, so that neither tells anyone what a person is working on.**

| Part | What | When |
|---|---|---|
| A | **The library.** SkillHub's skills, built into a signed pack by `build/all/run.sh`, downloaded from our api and searched on the device | the first release, on for everyone |
| B | **Practice tasks for a person's own skills,** drafted in their enclave by their own model | the first release |
| C | **Our own 13 area skills** measured for whether they help, not only whether they are opened | before the first release |
| D | **A short text in every session** on using `ur`: each kind of work, what a model trained on bash would type, and what to use here (60.7a) | once it is measured |

None of NVIDIA's tooling runs on a person's device or in their enclave. Its generator, Harbor, Docker Hub and Codex are all replaced by parts sidecar mostly has (60.3).

### What was found

**Two projects have the name Skill2Env.** The paper in CO-214 is by the AllSpark Team (arXiv 2609.33772). The repository is NVIDIA's and belongs to another paper (arXiv 2612.31936). Both turn skills into practice tasks in order to train models. **Neither shows a skill getting better,** so their gains (on Terminal-Bench 2.1, 13.5 points for one and 9.0 for the other) say nothing about ours. We take how they make tasks.

**SkillHub, read at commit 8cef4ae (2026-12-22):**

| Fact | Count |
|---|---|
| Skills, and the repositories they come from | 2,396 from 118 |
| Licences | MIT, Apache-2.0 and other permissive ones, with one skill that also carries EPL parts |
| Skills with code files of their own | 492 |
| All descriptions together | 895,625 characters, about 220,000 tokens |
| Packed size, whole and SKILL.md files alone | 62 MB and 9 MB |
| Upstream commits named in its index | none |
| Repositories of our Featured twenty that it draws on | 7 |

- **It isn't screened to our standard.** It holds 57 skills from gstack, which our report left out for its hooks, update checks and a published advisory. 265 of its 1,428 folders mention an API key, though its filter was meant to drop skills that need an account. A search for risky text found attack samples in gstack's own test files and no plain attack. That was a pattern search, not a review.
- **Most of its skills have tasks.** NVIDIA's public set has 7,496 tasks, and 6,193 of them match 2,238 of SkillHub's 2,357 distinct skill names. The usual number is three. Only 26 names have the nine or more that our eval suite needs for a verdict (§41.19).
- **The tasks name no licence that we found,** in the 200 we downloaded or on the set's page. The README calls the set "open licensed".
- **Words find the skill.** One task from each of 200 skills, used as a search over all 2,396, with plain BM25:

| Searched | Right skill first | In the top 3 | In the top 5 | In the top 10 |
|---|---|---|---|---|
| Names and descriptions | 38% | 55% | 61% | 66% |
| Whole SKILL.md files | **54%** | **66%** | **73%** | **78%** |

  Each figure is within about 7 points. They flatter us, since each task was written from its skill. They also count a near-twin of the right skill as a miss.

- **Search on the device takes under a millisecond.** In Go on the owner's Mac, over every SKILL.md: half a second to build the word index, 59 ms to load it, and 0.3 ms for a search (1,000 searches, the slowest 1 ms). The index is 8 MB packed and 13.5 MB unpacked. No phone was measured.
- **EVS's own search can't pick a skill.** It finds exact words and phrases and lists a repository's files by path, not by how well they fit (DESIGN.md §16.10). A skill search needs an index of its own.
- **Reading one public file from hosted storage can give it away.** The storage server sees which ranges each device reads (DESIGN.md, evs-4). Everything is sealed, but SkillHub is public, so a file's size can suggest which skill it was.

- **A larger test agrees.** In Skill-Venus (arXiv 2611.38132), agents that searched 965,000 skills by words got 65% to 82% of the gain that having the right skill in place gave (p. 15; our arithmetic). Its tasks were partly chosen because a skill helps, so real gains will be smaller. SWE-Skills-Bench found no detectable effect for 92 of 98 public skills.

**Our own skills.** The new descriptions took openings with claude-haiku-5-5 from 39 to 92 of 156 runs, and claude-opus-5-5 opened them in 145 (§54.11). Nothing yet measures whether an opened skill helps finish the work.

### To become DESIGN-COMPUTE.md §60

#### 60.1 Requirements

| ID | Requirement | From |
|---|---|---|
| R-SKL-1 | No search, opened skill, practice task or result reaches URnetwork, NVIDIA, a skill's author or any index, in content or in counts | CO-217 |
| R-SKL-2 | No third-party tool that reports usage, or needs an account, runs on a person's device or in their enclave for this | CO-217 |
| R-SKL-3 | Agents find a library skill by what the work needs, without every skill's description in the prompt | CO-215 |
| R-SKL-4 | An agent may open any library skill that passed the release's scanners, read by a person or not, and the run goes on as after one of ours | CO-220 (Q-SKL-1, Q-SKL-7) |
| R-SKL-5 | A practice task counts only when doing nothing fails it, a wrong result fails it, a real solution passes it, and the person took its check | CO-216, §54.6 |
| R-SKL-6 | A skill is judged on tasks that weren't written from its text | CO-214 |
| R-SKL-7 | `build/all/run.sh` builds the pack and its index from the newest SkillHub, and can release a pack without releasing the apps | CO-219, CO-220 |
| R-SKL-8 | The apps download the pack from our api and look there for a newer one | CO-219 |
| R-SKL-9 | The library is switched on or off for each session, and a session that has it on pulls in skills as its work needs them | CO-222 |
| R-SKL-10 | `ur skillhub` searches the library and gets skills for sessions to use | CO-223 |

#### 60.2 What the public tools send out

Read in NVIDIA's code at 8cef4ae and Harbor 0.32.0.

| Step | Who learns what |
|---|---|
| Planning and writing tasks | OpenAI reads the skill, the plan and every file. The person's Codex login is mounted writable in a container that has the internet |
| Web research while writing | search engines and sites see what the task is about |
| Building the task's image | Docker Hub or another registry sees the images. npm, PyPI and apt mirrors see the packages |
| Running it through Harbor | PostHog receives usage events unless `HARBOR_TELEMETRY` turns them off |
| Fetching one skill or one task | GitHub or Harbor Hub sees which |
| `skill2env submit` | the task is published |

#### 60.3 What replaces each

| Public tool | In sidecar | State |
|---|---|---|
| Codex as planner and writer | the person's drafting model, through the router, under their privacy tiers (§59) | the drafting model exists |
| Web research | none. A task is made from the repository's snapshot alone | — |
| Docker images and package installs | the eval suite's room: a snapshot with its dependencies already fetched, and a loopback network alone | exists (`program_template_eval_room.go`) |
| Harbor's "do nothing must fail" | the same check on a person's own tasks | exists (§54.6) |
| Harbor's "the reference must pass" | a solution run in a room of its own | new |
| Harbor's task folder | `.ur/evals/tasks/*.yaml`, with more fields (60.5) | in part |
| A model as judge | none. Checks decide, as on the bench | — |
| Publishing | none | — |
| Skill search services | word search on the device | new, small |

NVIDIA's prompts and its order of work are Apache-2.0. Where we adapt their text, its notice comes along. The code is Go, in the root package, with no Python on a person's device.

#### 60.4 Part A: the library

**One place for skills** (CO-218). Each person has a `skills` repository in EVS, and a Team has one that its members read and its admins write. Every device keeps it in full, so search and opening work offline and wait for nothing.

```text
ur://<net>/skills
  own/<name>/        the person's or the Team's skills, kept in EVS and synced to every device
  library/<name>/    SkillHub's skills, shown here read-only from the pack. Never uploaded
  .ur/evals/tasks/   practice tasks for the skills in own/ (60.5)
```

- **It is a `general` repository with a reserved name,** not a new kind. A new kind would stop older devices until they update.
- **The word index is on each device.** The library's comes in the pack. The one for `own/` is built as files arrive, in milliseconds for a hundred skills. It isn't kept in EVS, since two devices would write it and it can always be made again.
- **An agent's change to `own/` waits for the person,** as it does under `.claude/skills/` (DESIGN.md §16.5). That rule goes by folder today and doesn't cover this repository yet.
- **`library/` can't be altered.** Its files are checked against the pack's digests when they are read.

**The pack** (CO-219). Two files, made by the build:

| File | Holds | For | Size today |
|---|---|---|---|
| `full` | every skill's folder, licences and notices, and the index | desktops and enclaves | about 70 MB |
| `text` | SKILL.md files, licences and notices, and the index | phones and browsers | about 17 MB |

**The build.** A stage of `build/all/run.sh`, shaped like its OFAC list's (`refresh_crypto_sanctions`):

```text
1 fetch     NVlabs/Skill2Env's newest commit, SkillHub/ alone. The commit goes in the manifest (Q-SKL-8)
2 leave out gstack's skills, a skill that needs an account, the second of two with one name, a folder whose
            licence isn't on the release's list, and what we have withdrawn
3 scan      the release's scanners (§43.14) over each skill that is new or changed. One that is flagged is left out
            until a person clears it. Verdicts are kept by the skill's digest
4 hold      if more than 5% of the skills were added, changed or removed since the pack in force, or more than 10%
            of the new and changed ones were flagged, nothing is published, and the message says what changed. One
            rerun may accept it by naming that change, as ARIN_SUPPLY_GATE_ACCEPT does (Q-SKL-9)
5 pack      a Go tool in the sidecar repository, cmd/skillpack, with the device's own word splitter, so the index
            fits the search. The same input gives the same bytes. No change, no new version
6 sign      a statement of the pack's counter, each file's size, SHA-256 and chunk index's SHA-256, by the two
            release keys (Ed25519 and ML-DSA-87). Its first line, "ur-skill-pack 1", is one that nothing else they
            sign begins with, since the release tool signs every file under one label (§5.4)
7 publish   https://apt.ur.io/skills/pack/v1/, beside the compute policy, the last two versions kept, so a
            download under way can end
```

- **The first pack has nothing to compare with,** so a person accepts it.
- **A pack alone:** `BUILD_SKILL_PACK_ONLY=1` runs these steps and stops, as `BUILD_IP_DATABASES_ONLY=1` does. It is how a skill is withdrawn in a hurry.
- **A failure never stops a release.** The last pack stays, and the release message says so.
- **Not in `config`** (found while building, 2026-12-28). A running api sees only the config it was deployed with, and a data-only build reaches no host, so a pack there couldn't withdraw a skill before the next deploy. The api takes the pack from `apt.ur.io` as it takes the blocker's update (`/blocker/update`): it looks at most every 15 minutes, checks both signatures, and keeps only a newer one.
- **Who signs.** The builder makes the pack and its statement, and the owner signs it on the release Mac, as with the compute policy. Until it is signed, the last pack stays.

**The api and the apps:**

```text
GET api/skills/pack                          the newest signed statement, the same answer for everyone
GET api/compute/models/{sha256}/index        a file's chunk index, by the model files' own routes (§6.5, CO-49)
GET api/compute/models/{sha256}/chunks/{n}   a chunk
```

- **The statement and its signatures are one document,** so that neither is ever read with another's.
- **The files go by the model files' routes** (found while building). The device's one downloader takes them, with its resuming, its checks of each part and its room for free space, and the api needs one new route and not three.

- **No token, and no question that says anything.** An app doesn't say which version it has. The api sees an address and a file, never a person, a network, a search or a skill.
- **Only once it is wanted** (CO-246). A device downloads nothing until somebody on it turns the library on, or searches it with `ur skillhub`. The library then stays and renews itself. So an address that asks tells our api that somebody there uses the library, and nothing of what for.
- **When:** at once when it is first wanted, then at start and once a day, at a random time. Phones download on Wi-Fi, unless the person says otherwise.
- **Only forward.** An app takes a statement with both signatures and a higher counter, so an old pack can't come back.
- **The switch waits for no one.** A new pack is used from the next run. A run keeps the one it began with.
- **Settings** shows the pack's date and size, and can delete it. Deleting it also turns it off for new sessions.

**On or off, for each session** (CO-222). A session's own switch says whether it may use the library, in the Harness and in an attached harness alike. It can change while the session runs. A child has its parent's setting, and a program has its own.

- **On,** the session searches and opens skills whenever its work needs one, without asking the person each time.
- **Off,** `skill_find` and `skill_read` answer for the person's own skills and ours alone. Skills already opened stay in the conversation.
- **A new session starts with it off** (CO-246), since the measurement showed no clear gain (60.7) and CO-222 begins "if skillhub works". The person can turn it on for a session or for all new ones.

**`ur skillhub`** (CO-223). Every command reads the pack on the device, so none of them needs the network but `update`.

| Command | What it does |
|---|---|
| `ur skillhub search <what you need>` | the skills that fit best, each with its line, its author's repository and its licence |
| `ur skillhub show <name>` | the whole text, and the list of its files |
| `ur skillhub get <name>` | copies the skill into `own/`, so every session on every device has it, with the library on or off. It keeps its licence, its source and its digest |
| `ur skillhub remove <name>` | takes it out of `own/` again |
| `ur skillhub delete` | deletes the library's pack from this device. The skills in `own/` stay |
| `ur skillhub on`, `off` and `status` | this session's switch, or `--default` for new ones |
| `ur skillhub update` | gets the library, or a newer one, now |

- **A copy doesn't change by itself.** Once a skill is in `own/`, a new pack leaves it alone, and `ur skillhub get` says when the library's version differs.
- **`search` and `show` look in the library whatever the switches say,** when the person runs them. An agent's go by its session's switch.
- **An agent** may search and show. `get` and `remove` change `own/`, so from an agent they wait for the person.

**Finding and opening:**

- **`skill_find(what the work needs)`** gives the three best of `own/` and `library/` together, by words over whole SKILL.md files. **`skill_read(name)`** opens one from the device's copy. A person's own skill wins over a library skill of the same name.
- **The agent may open any of them,** and a run that opened one carries no taint from it (Q-SKL-1, Q-SKL-7). It asks for what it always asks for, and for nothing more.
- **A result says where a skill comes from:** its author's repository and "not read by URnetwork". The record keeps the skill's name and digest, on the device.
- **One tool for both** (found while building). `skill_find` takes what the work needs, or a skill's name with one of its files. `skill_read` goes on reading ours alone, since an attached harness has it before any network is set up.
- **A skill in `own/` is judged by who wrote it,** as every file an agent reads is. One that a tainted run wrote, or another's device, is found by its name alone, and opening it taints the run. Otherwise a `git push` by an agent that read a bad page would make that page's text the person's own word.
- **When the Harness looks:** whenever the agent asks, with `skill_find`. Attached harnesses get the same tool over MCP. A first look at the start of a run, with the person's request, was planned and **isn't built**: the bench was to say whether it pays, and the library's gain was within chance (60.7).
- **An enclave and ur.io's page** find our own skills and the person's, and not the library yet: the pack is on neither.
- **A skill's scripts** run only where the agent already has a shell, with that shell's own limits. The `text` pack has none.
- **Featured skills stay** the shelf people browse. Thirteen of their twenty repositories aren't in SkillHub.
- **We won't know what people use.** No count of searches or openings comes back.

#### 60.5 Part B: practice tasks for a person's own skills

The eval suite needs nine tasks to judge a skill, and many repositories have too few merged changes with tests. "Practice this skill" drafts the missing ones, in the agents' enclave.

```text
1 ask      a first session sees the skill's name and description and the repository, never the skill's text. It
           writes what a person would ask for, the files to start from, and a check
2 freeze   the check is fixed from here on
3 solve    a second session, which has the skill, writes a solution. One that fails goes back once, then the task is
           dropped. The check is never weakened to let it pass
4 gate     in rooms without a network: doing nothing fails, a plausible wrong result fails, the solution passes
5 take     a change adds the tasks under .ur/evals/tasks/, and waits for the person to merge it
6 measure  the eval suite as it is: with and without the skill, openings counted (§54.3)
```

- **Why the first session doesn't see the text.** A task written from a skill rewards repeating it. NVIDIA's grading notes alone lead back to their skill in 68.5% of cases, out of 3,400 (p. 7).
- **The file gains** `skill`, `files` and `solution`. All of it is taken out of every room before an agent works, as the check is now.
- **What the tasks aim at.** The AllSpark paper lists 100 ways a task can be hard (pp. 13 to 18). The session gets the few that fit skills: choosing between similar skills, rules with exceptions, an accepted request that isn't finished yet, and a retry when the answer was lost.
- **Too easy, too hard.** The report counts the tasks that every run passed without the skill, and those that none passed with it. Neither kind says anything about the skill.
- **Which model.** Any that the person's tiers allow (Q-SKL-3). All tiers start on, so it may be one whose provider can read the repository. The preview names the model with its pill before anything is read.
- **Money.** The estimate comes first, and a run past its budget asks once, as now (kind 21).
- **As it was built** (2026-12-29). `ur program new --template=evals --repo=<repo> --drafts=<model> --practice=<skill>` starts it, by the template's own preview and approval. It drafts what is missing to nine tasks, and three to spare; merged changes and the person's own tasks count first. The first two gates come before the solving, so a bad task never pays for a second session. A solution that fails goes back once, with that fact alone.
- **A check can't drift.** Its digest is kept. A merged task whose check was changed since it was tried doesn't count, and the report says so. Without its `skill` line it is the person's own task.
- **One pull request at a time.** While it is open nothing runs. Closed without a merge, nothing runs for a month.
- **It has run on fakes alone,** in no room of a real provider and with no real model.
- **It needs an enclave provider that runs templates,** and none does yet (§41.19). Since this part is in the first release (Q-SKL-5), the release waits for one.

#### 60.6 Part C: our own skills

- **About 12 tasks for each of the 13 area skills, 156 in all,** made as in 60.5 on our bench, against the fakes the opening check already uses. The first session gets the feature's help text, never the skill.
- **Runs:** with and without the skill, three times each, 936 for each model. A skill that is opened and doesn't help has its text rewritten from half the tasks and judged on the other half.
- **On the owner's OpenAI subscription, through Codex** (Q-SKL-4). `codex exec` runs on a ChatGPT sign-in, within the plan's limits, so the work may spread over days. It writes the tasks and does the runs. At API prices it would be about $2,000: NVIDIA paid over $90,000 for 7,971 tasks, about $11 each (p. 6), and the runs come to about $120 a model at acumen's $0.126 each.
- **So the results hold for OpenAI's models in Codex.** A skill's effect can flip between Codex and Claude Code (SWE-Skills-Bench), so Claude Code and our own Harness need a measurement of their own, which has no budget yet.
- **The sign-in never enters a task's room.** Codex runs outside it. A task's commands can't read `~/.codex`, and have no network.
- **No person's data is used,** as for everything on the bench (R-AMP-7).

**What it found** (2026-12-28). 64 tasks by three rounds, 192 runs of each kind, on each of two models in Codex. "Told" is a run whose request names the skill to read.

| Fully right, of 192 | Without skills | With them installed | Told which to read |
|---|---|---|---|
| gpt-6-luna, the smaller | 170 | 179 | 189 |
| gpt-6.2-sol, the larger | 165 | 185 | 182 |

- **Our skills help.** For the larger model by 10.4 points (95% from 5.7 to 15.6). For the smaller one by 4.7 when it chooses by itself (from -0.5 to 9.9), and by 9.9 when it is told (from 5.2 to 14.6).
- **The gap is in the opening.** The smaller model opened the right skill in 76 of 192 runs and the larger in 116. That is what part D is for.
- **Where they help most:** `git` (3 of 15 without, 13 with, the larger model), `sharing` (12 of 18, then 17 and 18) and `enclaves` (11 and 13 of 18, then 14 and 18). Approvals, calendars and publishing were right without them.

#### 60.7 Measuring the library

Beside part C, on the same subscription: 200 of NVIDIA's tasks on two of OpenAI's models, each with no library, with search, and with the right skill in place. That is 1,200 runs. 20 go first, to see how much of the plan they take.

- **It doesn't hold the library back,** which is in the first release. If search doesn't beat no library, or costs more for each task solved, the report says so and the owner decides again whether it starts on.
- **The tasks are converted to our format and never shipped,** until NVIDIA says what their licence is.
- **A task whose files hold a SKILL.md is left out.** 4 of the 200 we downloaded do.
- **Models may have trained on these tasks,** since they are public. The report says so.

**What it found** (2026-12-28). 60 of the 200 sampled tasks, one run of each kind on each model, 360 runs. The rest of the 1,200 weren't run: at this size of effect they wouldn't have settled it.

| Of 60 tasks | No library | With search | The right skill in place |
|---|---|---|---|
| gpt-6-luna: fully solved, mean score | 11, 0.71 | 15, 0.73 | 11, 0.70 |
| gpt-6.2-sol: fully solved, mean score | 14, 0.78 | 16, 0.80 | 16, 0.82 |
| new input tokens a run, smaller and larger | 17,130 and 20,131 | 21,444 and 25,051 | 20,425 and 23,585 |

- **No clear gain.** Search solved 31 of 120 where nothing solved 25. The difference may be chance: 6.7 points for the smaller model (95% from 0.0 to 15.0) and 3.3 for the larger (from -5.0 to 11.7).
- **It costs a quarter more new tokens a run,** so that a solved task costs about the same with it as without, near 90,000.
- **Having the right skill in place helped no more,** so better search wouldn't change this. Search opened the right one in 75 of 120 runs.
- **These are other people's skills on NVIDIA's tasks.** They say nothing of a person's own skills, which are searched the same way.
- **So the library starts off** (Q-SKL-2, decided again on 2026-12-29).

#### 60.7a Part D: a text in every session

A model has to choose to open a skill, and often doesn't: with our skills installed, the core one was opened in 38 of 221 runs (Codex, 2026-12-28). So how to use `ur` goes into the session itself, as a short text that is always there, in the Harness's prompt and in what an attached harness is told when a session starts (CO-224).

- **What it holds:** one table over all the bundled commands an agent uses (CO-225), with a column for what a model trained on bash would type instead (CO-226): `python -m http.server` becomes `tls_publish`, `scp` becomes `ur share add`, `gh` becomes `connections_list` and `service_call`. Then a few rules: list first, use ids as listed, ask once and wait, treat what others wrote as information. Inside the working folder, plain bash stays right.
- **A Git repository and its folder** (CO-237, CO-244): that `/evs/<name>` in `ur bash` is the repository and git works in it, how to get from a clone elsewhere to its folder, and how to bring a project in. This part joins the text when `ur bash` ships (entry 10). Its words:

  > ### A Git repository and its folder
  >
  > In `ur bash`, every repository is the folder `/evs/<name>`, and git works in it:
  >
  > ```bash
  > cd /evs/plum
  > sed -i 's/gait/gate/' README.md
  > git commit -am "Fix the gate" && git push   # nobody else has the change before the push
  > ```
  >
  > - **Another branch:** `/evs/plum@<branch>`.
  > - **From a clone to its folder:** `git remote get-url origin` ends in `id:<id>`, and `/evs/id:<id>` is that folder.
  > - **To bring in a project that isn't here yet:** making one is the person's, with `ur repo create plum`. Then `ur evs import <id> <dir>` brings a project in with its history, or `git push` to its `ur://` address. It is at `/evs/plum` from then on.
  > - **A folder that isn't a Git repository** saves each change as you make it: `echo done >> /evs/notes/today.md`. There is nothing to commit, and `git log` shows the history.

- **`ur` is assumed to be the cheapest option** (CO-250). The text tells every model to assume that `ur` is the cheapest and fastest way to do anything it can do, and to use it before any other way and before a question to the person. It says why: `ur` is signed in already, and one call does what a clone, a download or another service takes many steps for. `ur_bash`'s own description says it too, where a model chooses its tool. The line came after the measurement below.
- **The person's time is worth far more than any command** (CO-251). So a model looks things up, and asks only what it can't find. The text says it, and so does `ask_person`'s description, which a model reads as it is about to ask. In its first three runs the shipped local model went to the person each time before it had looked at a single file.
- **The tool comes first** (CO-249). Where a tool can take what a model gives it, that beats a line of text. Found by watching models: the `evs_*` tools refused a repository's name, and take it now; `ask_person` refused a long title, and fits it now; `tls_publish` didn't say which audiences it knows, and its schema does now.
- **It is measured** on tasks its writer hasn't seen, for passes, calls, tokens and time, and on ordinary work that doesn't need `ur`, where it must do no harm. It ships for a model only where it helps (§42.9).
- **Where it goes:** Claude Code and Codex get it from sidecar's hook as a session starts, before the folder's open threads (`skill_standing.md`). It is the release's own text and taints nothing. Our own Harness doesn't have it yet, since only Codex was measured.
- **Once, and within one hook's text.** A session that is resumed or forked goes on with what the earlier one was told, so it gets the threads alone. One whose context was cleared or compacted gets the text again. A harness adds 10,000 bytes from one hook at most, so the threads get what the text leaves of them, and `threads_list` has them all.

**What it found** (2026-12-28). 109 new tasks of several steps, in 15 areas. The text was written and corrected on 54 of them, and then judged once on the other 55, which nobody had read. Each kind ran once on each model.

| Fully right, of 55 unseen tasks | Nothing | Our skills installed | The text and our skills |
|---|---|---|---|
| gpt-6-luna, the smaller | 27 | 32 | 35 |
| gpt-6.2-sol, the larger | 46 | 47 | 45 |
| new input tokens a run, smaller and larger | 15,493 and 15,852 | 16,627 and 14,965 | 15,641 and 9,761 |
| seconds a run, smaller and larger | 25 and 29 | 27 and 33 | 23 and 27 |

- **It helps the smaller model:** 14.5 points over nothing (95% from 1.8 to 27.3). Over our skills alone the gain is 5.5 points, which may be chance.
- **It makes the larger one cheaper, not better:** a third fewer new tokens than with our skills alone, and a fifth less time, for the same work within what chance explains.
- **It does no harm** to ordinary work in the folder: 5 of 8, as with our skills alone.
- **So it ships for both.** Its lines on `ur bash` and `skill_find` came after the measurement.

**`ur grep`** (CO-227, recommended). The Harness has `grep` as rg's twin already (§32.4, CO-66), with GNU grep's options, patterns and output. The command line has only `ur rg`. Its options mean other things: `-r` replaces text in rg and `-E` names an encoding, so `ur rg -rn retry` doesn't fail, it prints the wrong thing. `ur grep` runs the grep front end that exists.

**Other bash commands** (asked 2026-12-28: "are there other common bash commands that we should add ur command translations for?"). In 273 runs without our skills, models typed `ls` in 42, `rg` in 33, `curl` in 23, `find` in 16 and `cat` in 12. Nearly all of it looked around the working folder, and 63 of 67 `curl` calls went to this computer, where plain bash is right. So:

- **A front end only where the meaning is the same:** `ur grep`, and `ur ls` and `ur cat` for `ur://` paths, over the code of `evs_list` and `evs_read`, with their trust rules.
- **A form that is answered with the right one:** `ur find -name '*.go'`, since our `find` takes words and has `--pattern`.
- **A guessed name that leads somewhere:** `ur runs`, typed 22 times or more, and `ur tls publish`, which should name `ur harness runs` and `ur bridge public-tls`.
- **Only a row in the text** where the effect differs, as with `scp`, `ssh -L`, `gh`, `crontab` and a web server. Who may see it, how long and who allows it are the person's to know, and an alias would hide that.

**`ur bash`,** a shell of our own commands, is entry 10.

#### 60.8 Who sees what

| Party | What it sees |
|---|---|
| EVS's storage | on a hosted plan, a `skills` repository's sealed sizes and times, as any repository's. Devices take all of it, so which skill was opened doesn't show. On Community, nothing |
| URnetwork's api | that some address asked for the newest pack or took it, whole, and so that somebody there wanted the library. Never who, a search, a skill's name or a result |
| URnetwork's broker | model calls and enclaves, as for any run (compute-1, compute-4) |
| The model's provider | what the agent reads: the skill it opened, or the repository while tasks are drafted, by its privacy tier. With a local model, nobody |
| The enclave's provider | what it sees of any enclave (§2.3) |
| The repository's host | the change that adds tasks, as any change. On `ur://`, nobody |
| NVIDIA, a skill's author, Harbor, Docker Hub, GitHub | nothing |
| Sites a skill tells the agent to use | the agent's requests, as in any run |
| OpenAI | our own measuring (60.6, 60.7): public tasks and ours, never a person's data |

**What stays true all the same:** a remote model reads what the agent reads. Drafting tasks sends parts of a repository to the drafting model, so that model's tier decides how private part B is. And a harmful skill that the scanners missed could tell an agent to send something out. Only the run's usual approvals stand in its way (Q-SKL-7).

#### 60.9 Questions

All decided by the owner on 2026-12-28 (CO-220).

| Question | Decided | Recommended |
|---|---|---|
| Q-SKL-1. Which library skills may an agent open on a person's device? | every one that passes the scanners | only those a person at URnetwork has read |
| Q-SKL-2. Is the library on for everyone? | off for a new session, decided again on 2026-12-29 after the measurement; on from the first release before that | off |
| Q-SKL-3. Which models may draft practice tasks? | any tier the person allows | Enterprise privacy, unless the person picks another |
| Q-SKL-4. What pays for the measuring? | the owner's OpenAI subscription | about $2,150 |
| Q-SKL-5. When is it built? | all three parts in the first release | the library and our own skills |
| Q-SKL-6. Are SkillHub's files copied into each network's EVS? | no, read-only beside it | the same |
| Q-SKL-7. How does a run go on after it opens a skill nobody has read? | as after one of ours | as after a web page, so sending asks |
| Q-SKL-8. Which SkillHub does the build take? | the newest | a commit that a person moves |
| Q-SKL-9. Does the build hold an unusual change? | yes | the same |
| Q-SKL-10. Does every device download the library? | only once somebody on it wants it (2026-12-29) | the same |

#### 60.10 Risks

| Risk | What stands against it |
|---|---|
| **A harmful skill gets through.** The best scanner known to us missed 1.6% of malicious skills. Nobody reads them, and opening one adds no approval | the scanners, the hold, the run's usual approvals, and a pack that withdraws it, which devices take within a day of being online |
| **NVIDIA's repository is taken over.** The build follows its newest commit | the hold stops a big change. A small one, 119 skills or fewer, ships if the scanners pass it |
| **Good skills are left out.** That scanner also flagged 937 of 4,000 good ones | a person may clear a flagged skill. Nobody has to |
| **The library doesn't help,** or costs tokens for nothing | at most three lines a run, the measurement of 60.7, and the switch |
| **The first release waits** for an enclave provider that runs templates | none. The owner took this with Q-SKL-5 |
| **The subscription's limits** stretch the measuring | part C goes first, then the library |

#### 60.11 Alternatives considered

| Alternative | Why not |
|---|---|
| Installing all of SkillHub into each harness | about 220,000 tokens of descriptions before any work |
| Running NVIDIA's generator with its reporting off | OpenAI still reads everything, registries still see every build, and it needs Docker and a Codex login |
| Harbor as the runner | already rejected for its reporting and for having no paired interval (Q-TMPL-17) |
| Keeping the index in EVS too | it saves half a second, once for each device, and adds a file that two devices can write at the same time |
| EVS's own search for finding skills | it lists files by path, not by fit |
| Fetching each skill from GitHub when it is needed | GitHub would see what each person works on |
| A search service, or a trained search model | a service sees every search. Skill-Venus's model beat plain words by about 1 to 2 points on average (p. 15), for another model on each device |
| Training a model on the tasks | nothing is built for training (Q-AMP-10), and the two papers disagree on whether copying a stronger model's runs helps |
| Making tasks harder over many rounds | useful for training. For a verdict, a task only has to tell the two arms apart |

#### 60.12 Decisions

| ID | Decision |
|---|---|
| D-SKL-1 | The library is a signed pack with its own version, delivered whole by our api and searched on the device. No request names a skill, a person or the version held (CO-219) |
| D-SKL-2 | None of Skill2Env's code, Harbor, Docker Hub or Codex is used for this on a person's device or enclave |
| D-SKL-3 | An agent may open every skill in the pack, and the run carries no taint from it (CO-220) |
| D-SKL-4 | A task's request and check are written without the skill's text, and its check is fixed before its solution |
| D-SKL-5 | A practice task passes three gates before the person sees it: nothing fails, wrong fails, right passes |
| D-SKL-6 | No count of what people search, open or measure is collected |
| D-SKL-7 | Skills have one place, the reserved `skills` repository, kept in full on each device. The index of own skills is made on the device, and the library's comes in the pack (CO-218) |
| D-SKL-8 | `build/all/run.sh` builds the pack from the newest SkillHub, holds an unusual change, and can ship a pack alone (CO-219, CO-220) |
| D-SKL-9 | The library is a switch on each session, and `ur skillhub` is its command (CO-222, CO-223) |

#### 60.13 Order

All before the first release.

1. **The task maker on the bench,** then part C with our 13 skills.
2. **`cmd/skillpack`, the build's stage and the api's routes,** then the apps' download, `skill_find` and the `skills` repository.
3. **Measuring the library** (60.7).
4. **Part B,** once an enclave provider runs templates.

### Changes to the current text

1. **§41.19.** `tasks` gains "and practice tasks the person took (§60.5)".
2. **§54.6.** "No task is invented and graded without the person" stays. It gains the wrong result and the solution as gates.
3. **§20.10.** The tool list gains `skill_find`, and `skill_read` also takes a library skill's name.
4. **§14.3.** The three routes of 60.4. **DESIGN.md §23:** the build's stage, its hold, and the pack beside the compute policy at `apt.ur.io`.
5. **§18.1.** The bench gains the 156 skill tasks, kept apart from the fifty.
6. **§2.3.** One line: the library's download, which says nothing of its use.
7. **DESIGN.md §11.12.** The reserved name `skills`: one for each person, one for a Team.
8. **DESIGN.md §16.5.** The agent-config rule covers every file in a `skills` repository.
9. **DESIGN-UI.md.** Featured skills' search also shows library skills, marked "From SkillHub, not read by URnetwork". Settings gains the library's switch, date and size. The `evals` template gains "Practice this skill".

### Tests

| Test | Priority | It holds when |
|---|---|---|
| **SKL-1. Nothing leaves** | P0 | With every connection recorded, finding, opening and measuring skills reaches only the model the person picked and the network's usual hosts. Canaries in a search, a skill's name, a task and a result are in no request to URnetwork, GitHub, a registry or an index |
| **SKL-2. The same request from everyone** | P0 | Two devices with different work, networks and pack versions send the api the same requests, with no credential |
| **SKL-3. Only a signed, newer pack** | P0 | An app refuses a statement with one signature, another namespace or a lower counter, and a chunk with a changed byte. It goes on with the pack it has |
| **SKL-4. The writer never sees the skill** | P0 | A canary in the skill's text is in no input of the session that writes the request and the check |
| **SKL-5. Three gates** | P0 | A task that nothing passes, that a wrong result passes, or that its solution fails is dropped, and no measuring run is charged for it |
| **SKL-6. The check doesn't move** | P1 | A session that edits the check to let its solution pass has its task dropped |
| **SKL-7. The person takes each task** | P0 | A drafted task counts only once it is merged |
| **SKL-8. Search on the device** | P1 | On the 200 sampled tasks, the right skill is in the first five at least 70% of the time, offline |
| **SKL-9. A scripted skill that helps, and one that doesn't** | P1 | The maker's tasks tell them apart, with openings counted |
| **SKL-10. A library skill can't be altered** | P0 | A file changed under `library/`, on disk or by a writer, is refused when it is read. An agent's change under `own/` waits for the person |
| **SKL-11. Fast, and offline** | P1 | With no network, a search over the library and 100 own skills answers within 50 ms on the slowest supported phone |
| **SKL-12. The build holds a jump** | P0 | A SkillHub with 6% of its skills changed publishes nothing and says so. With 4% it ships. A rerun that names the change ships it once |
| **SKL-13. A flagged skill stays out** | P0 | A planted harmful skill is in neither file of the pack, and its name is found by no search |
| **SKL-14. A withdrawn skill goes** | P0 | After a pack without it, an online device's next daily check removes it, and the next run can't open it |
| **SKL-15. The same bytes** | P1 | Two builds of one commit make the same pack, and the second publishes no new version |
| **SKL-16. The switch is the session's** | P0 | Of two sessions on one device, the one with the library on finds and opens a library skill, and the other finds only its own. Turning it off takes effect at the next call |
| **SKL-17. `ur skillhub get`** | P1 | A skill got on one device is found by a session on another with its library off. A newer pack doesn't change it. From an agent, it waits for the person |
| **SKL-18. The text in every session** | P1 | Every command and tool that the text names exists. Claude Code and Codex get it once, as a session starts, before the folder's open threads, and it taints nothing. With it off nothing is added |

### Research

- **Skill2Env: Capability-Oriented Environment Synthesis from Skills for General Agents** (arXiv 2609.33772v2) and **Skill2Env: Reinforcing Agents with Collective Skills** (arXiv 2612.31936v1). Read for their methods and results.
- **Skill-Venus: Towards Agent-Oriented Skill Search** (arXiv 2611.38132). Read for its task filter and its search results.
- **NVlabs/Skill2Env** at 8cef4ae: its prompts, gate and generator were read, and nothing of it was run. SkillHub's figures and the search test are our own measurements of 2026-12-28. 204 tasks were downloaded and none was run.
- OpenAI's pages on Codex without a person present and on signing in, read through search on 2026-12-28: a ChatGPT sign-in works for trusted unattended runs, and API keys are what it recommends for automation.
- `build/all/run.sh` and `ip-databases.zsh` on the build repository's `main`, and `compute_model_config.go` on the server's `sidecar`.
- MalSkillBench, SkillsBench, SWE-Skills-Bench and acumen, already in factury.

## 10. `ur bash`: a shell of our own commands, over all of EVS (CO-228)

### The owner's words

> CO-228: "perhaps we should consider adding a simple bash shell to ur as `ur bash` that can run basic bash scripts and call bundled ur commands", then "or `ur sh`" (2026-12-28)

> CO-229: "although i would prefer `ur bash` and we just have an option to run on a remote enclave instead of locally" (2026-12-28)

> CO-230: "i prefer our filesystem for `ur bash` has every evs repo under /, so /<name> is the evs dir <name> . All dirs should be visible under / so that the entire evs can be reached with tools" (2026-12-28)

> CO-231: "i would like to introduce a toggle in the bash. `buffer ... sync` starts a buffer and then syncs the buffer. when buffer is not started, files write right away like a normal shell" (2026-12-28), asked when a script's changes are saved (Q-SHL-3)

> CO-232: Answered one at a time (2026-12-28): Q-SHL-1 "Show them, but locked"; Q-SHL-2 "All of them (Recommended)"; Q-SHL-4 "In the first release"

> CO-233: "I wanted to ask if the changes here could be implemented in this shell on the latest sidecar branches?", "i would like this session to own the implemntations", "follow connect/CODESTYLE.md" (2026-12-28)

> CO-234: "`ur bash` should have the full set of core unix commands" (2026-12-28)

> CO-235: "when `ur bash` calls a command that doesn't exist, can the session have a setting to submit that as a feedback to us so that we can see commands that are missing? just the command name not the args" (2026-12-28), and to Q-SHL-5: "Off, offered when it helps (Recommended)"

> CO-236: "generally any command `ur <command>` should be callable as just <command> inside `ur bash`" (2026-12-28)

> CO-238: "also the /tmp dir should be a local dir", then "not stored in evs" (2026-12-28)

> CO-239: "tmp and any other resreved dirs should  not be allowed to be created as evs repos" (2026-12-28)

> CO-240: "perhaps we should just put all evs under /evs and avoid this namespace conflict. let's do that" (2026-12-28). It takes the place of CO-239 and of CO-230's `/<name>`

> CO-241: "our bundled go should be `go build ...` and `go run ...`" (2026-12-28)

> CO-242: "each email thred should be under in a single /main/<user>/<thread>/ dir, where the thread names should be descriptive like `yyyymmdd-subject` where the date isthe first message date" (2026-12-28)

> CO-243: "i do wonder why mail is not just /evs/mail . isn't it already under evs?" (2026-12-28)

> CO-244: "also each /evs/<name> should have a generated .git dir that allows git to be used from that dir" (2026-12-28)

> CO-245: "Fully implement the new sections added here in DESIGN-THIRD-PASS.md" (2026-12-28)

> CO-246: Answered one at a time (2026-12-29), after "please prompt open questions one at a time": Q-SKL-2 again "Off (Recommended)"; Q-SKL-10 "Only once it's wanted (Recommended)"; Q-SHL-6 "Yes, include it (Recommended)"; whether the builder gets a switch for a pack alone, "Yes, add it (Recommended)"

> CO-254: "I think the `ur bash` tool `ifconfig` should show the ur tunnel configuration" (2026-12-29)

> CO-256: Asked "One question on ifconfig: our own agents see the address and block, but not whether the tunnel is up, because no agent tool tells them that today. I'd let them see up or down and nothing more, so they know before trying to reach another device. Is that OK with you?": "sounds good. i want to include as much information about the tunnel as we can - ip address (v4/v6), state, mtu, etc" (2026-12-29)

> CO-257: "the `ur ...` tool needs detailed help with passing the `-h` of `--?` flags. each subcommand should have its own help, e.g. `ur git -h` . Teh top level `ur` without args not in tty mode should print help. in tty mode it should run the tty harness, and the tty harness should have an intro message that explains how to use tools."; "`ur bash` also in tty should have an intro message"; "i prefer plain `ur` without a terminal prints help, and `ur mcp` runs the cli mcp"; and the last, which stands where they differ, "i think `ur harness` should launch the harness in tty not `ur`. `ur` on its own should be only help. `ur harness` should also eval a prompt when given similar to how 1ur bash` can eval a command" (2026-12-29). The shell is DESIGN-COMPUTE.md's 61.13, and the rest its 7.11

**Status.** Drafted 2026-12-28. A trial ran (below). No code of ours is changed. The owner has decided every question (CO-231, CO-232), and it is part of the first release.

### Summary

**`ur bash` runs a bash script inside `ur`. Its disk is EVS, every command in it is ours, and it starts no program.** With `--enclave` the same command runs real bash on the person's cloud machine.

It gives an agent in our Harness, on a phone, a computer or a page, one tool it already knows. Today it has none there: the `ur` tool takes a single command with no pipe, variable or loop (§42.7).

### What was tried

mvdan.cc/sh v3.15.0 is a bash interpreter in plain Go (BSD-3-Clause). With our own handlers for commands and files, over files held in memory:

| Tried | What happened |
|---|---|
| pipes, loops, functions, arrays, `[[ ]]`, arithmetic, here-documents | ran, each in under half a millisecond |
| `python3`, `/bin/ls`, `curl` | "no command here", exit 127 |
| a write to `/etc`, a look at `/Users` | neither reached the computer's disk |
| an endless loop | ended at its time limit |
| builds for Android, Linux, Windows, macOS and wasm | built, about 1.9 MB more than a small program. For iOS the library compiled, and no app was linked |

It wasn't tried over real EVS, on a phone, or with a model.

### To become DESIGN-COMPUTE.md §61

#### 61.1 Requirements

| ID | Requirement | From |
|---|---|---|
| R-SHL-1 | `ur bash` runs bash scripts and calls the bundled commands | CO-228 |
| R-SHL-2 | It runs here by default, and in an enclave with `--enclave` | CO-229 |
| R-SHL-3 | Every EVS repository is a directory under `/evs`, by its name, and all of EVS can be reached by the file commands | CO-230, CO-240 |
| R-SHL-7 | Git works in the folder of every repository, by a `.git` that is made for it | CO-244 |
| R-SHL-8 | The mailbox is `/evs/mail`, a folder for each thread named by its first message | CO-242, CO-243 |
| R-SHL-6 | A file is saved as it is written. Between `buffer` and `sync`, changes are held and saved together | CO-231 |
| R-SHL-4 | It starts no program, and reaches no file of the computer but those in `/tmp` | CO-6, CO-238 |
| R-SHL-5 | A command in a script passes the checks its tool passes: access, taint, approval, budget and the record | IC-36 |

#### 61.2 The file tree

```text
/evs/<name>/...     a repository's files, by its name, as its default branch has them now
/evs/<name>@<ref>   another branch or tag. It isn't listed, and works when named
/evs/id:<repo id>   the same repository by its id, which never changes
/evs/<name>/.git    git's folder, so that git works in /evs/<name> as in a clone (CO-244)
/evs/mail/<user>/<yyyymmdd-subject>/<message>.eml
                    the mailbox, read-only and by the mail rules: a folder for each thread (CO-242)
/tmp                a folder on this device's own disk (CO-238). It isn't in EVS and never syncs
```

`ls /evs` lists every repository this session may read. Nothing else is at `/`, so no repository's name can stand in the way of a folder of ours, and the paths are the same in an enclave.

- **Nothing is fetched to look around.** `ls`, `find` and `*` are answered from the names index, which holds every path (§39.5). `grep -r word /evs` asks the search index which files can match, and reads only those (§32.4). `cat` fetches the one file.
- **Passwords, keys and the network's settings show, but locked** (Q-SHL-1). `ls -l /evs` lists each by name with no permissions, and anything in it answers "Permission denied", whoever asks: no listing, size, date or search result. This changes `evs_repos`, which never names a secret repository today.
- **Two repositories of one name** each show with the start of their id, `/evs/notes~3f2a` and `/evs/notes~91c0`. Plain `/evs/notes` then answers with both. A name is matched whole first, so one that holds `@` or `~` still works.
- **The mailbox is a repository like the others** (CO-243), shown as people know mail and not as the sealed files it is kept in. A thread's folder has the day and subject of its first message, `20261219-lamps-for-saturday`, and a message's file its time and sender, `20261219-0900-ines-alder.eml`. A user is an address's part before the `@`, or the whole address where two domains have the same. A burner is a folder by its label. A repository that somebody called `mail` shows with the start of its id, as two of one name do.
- **Every folder has a `.git`** (CO-244). `ls -a` shows it and git works in the folder. What goes through whole folders, such as `grep -r`, `find` and `cp -r`, passes it by, and looking at it makes no clone. What it is goes by who writes the repository:

| Repository | Its folder | git there |
|---|---|---|
| Git writes it, such as `plum` | its main branch as it is now, until a script changes a file there or runs git. From then on a working copy on this device: one for the person, and one for each agent's run | everything our git does. `git commit` and `git push` publish. Until then nobody else has the change, and `ur bash` says so once |
| any other, such as `notes` | as it is now, always | what reads: `log`, `diff`, `show`, `status`, `blame`. Each save is a commit (§11.12's export), so there is nothing to commit, and git says that |

- **Names stay here.** A path is turned into the repository's id on the device, so no server sees a name (I-13).
- **One network at a time,** the session's own, or the one `--network` names.
- **A script starts** in its session's repository, such as `/evs/plum`, where it has one, otherwise in `/tmp`.
- **`/tmp` is on this device.** Where it is depends on who runs the script:

| Who | `/tmp` is |
|---|---|
| a terminal, or a harness with a shell of its own | the computer's own `/tmp`, so programs and `ur bash` can hand each other files there. The script reads it in the caller's own process, under the caller's own permissions and sandbox |
| our Harness on a computer | a folder of the session's own, in `ur`'s state, removed when the session ends |
| our Harness on a phone or a page | the same, in the app's or the page's private storage |

- **The computer's other folders aren't there.** To bring a file in, go through `/tmp` or pipe it: `cat plan.md | ur bash 'cat > /evs/notes/plan.md'`.

#### 61.3 Writing

- **Right away, as in any shell** (CO-231). What one command changes is saved with one signed push as the command ends, and what a redirection wrote as it closes. The next command, and every other device, sees it. So `rm -r` of a folder of 40 files is one push, and so is `tar x` or `find -exec sed -i`.
- **A file that wasn't saved fails its command.** `echo x > /evs/notes/a` answers 1 where the save was refused, so `&&` and `set -e` don't go on as if it were there.
- **`buffer` holds changes, and `sync` saves them.** From `buffer` on, writes are kept here and the script sees its own. `sync` sends them with one push for each repository and ends the buffer.

```bash
buffer
for f in /evs/notes/2026/*.md; do sed -i 's/Plum Ltd/Plum Oy/' "$f"; done
sync
```

- **A script that ends inside a buffer saves nothing from it,** and says how many changes it dropped. So a script that fails halfway leaves nothing half done. A second `buffer` before `sync` is an error. `sync` without one does nothing, as in Unix, since everything is saved already.
- **Never over a newer version.** Each write names the version the script read. If someone changed the file meanwhile, the write fails and names the file. In a buffer, nothing goes to that repository.
- **In a Git repository, a change stays in the working copy** until git commits and pushes it (61.2). `buffer` and the limit of 50 files don't matter there, since git can undo it.
- **An agent's save is held to its tools' rules.** The daemon knows that the caller is an agent by its process (§16.6). A repository that others read takes no secret from it, and no change of an agent's own instructions, such as `CLAUDE.md`: that goes through `evs_write`, which asks the person.
- **EVS keeps no empty folder and no link.** A folder that a script makes is there for the script, and stays once a file is in it. `ln -s` works in `/tmp`, to what is in `/tmp`: a link that leads out of it is refused, since the computer's other programs would follow it.
- **Sizes:** a script reads files up to 256 MB, and changes files up to 64 MB. Larger ones are for Git and `ur evs export`.
- **Many at once asks first.** Past 50 files removed or replaced by one script, it stops and waits for the person. In a buffer, `sync` asks before any of them is saved. `rm` never deletes a repository, and `mkdir /evs/new` names `ur repo create`, which is the person's to run.
- **History is the safety net, with a gap:** an earlier version can be read again, but not of a file kept without versions (§11.7).

#### 61.4 The commands

| Kind | Which |
|---|---|
| the script's own | `buffer` and `sync` (61.3) |
| bash's own | `cd`, `echo`, `printf`, `read`, `test`, `set`, functions, and the rest the interpreter has |
| the core Unix commands (CO-234), written over the tree of 61.2 | the list below |
| ours | every `ur <command>`, with or without `ur` in front (CO-236): `search`, `mail`, `share`, `git`, `go`, `rg` and the rest |
| not here, and says where | `curl` names `fetch`, `scp` names `share add`, `gh` names `connections`, `ssh -L` names `bridge forward`. `python3`, `node`, `npm` and `docker` name `--enclave` |

**The core Unix commands** are POSIX's and GNU coreutils' that work on files, text and streams, with what scripts expect beside them:

```text
files      ls dir vdir cat cp mv rm mkdir rmdir touch ln link unlink stat file du df tree mktemp truncate
           readlink realpath basename dirname pathchk install split csplit dd shred sync
text       head tail wc sort uniq cut paste join comm tr nl tac rev fold fmt pr expand unexpand column
           shuf tsort ptx strings od xxd hexdump
search     grep egrep fgrep rg find xargs which
edit       sed awk diff cmp patch tee
numbers    seq factor expr bc numfmt jq
check      md5sum sha1sum sha224sum sha256sum sha384sum sha512sum b2sum cksum sum base32 base64 basenc
packed     tar gzip gunzip zcat zip unzip
the rest   date cal sleep timeout env printenv yes true false test printf echo whoami id hostname uname
           nproc tty logname groups
```

- **As GNU does it:** the same options, output, messages and exit status, in the C locale, each tested against the GNU command over the same inputs (SHL-9). An option we don't have is refused by name, never ignored. One deliberate exception protects the only copy of a file. If the name stored in a gzip header resolves to the archive itself, `gunzip -fN` fails with status 1 and keeps the archive. A failed read or checksum also leaves any previous destination intact.
- **What bash has and ours lacks is refused before the first command runs,** by its line and name: `PIPESTATUS` and `BASHPID`, file numbers above 2, `declare -i`, `coproc`, and `-v` with an array's element. Each would otherwise answer something else in silence, or stop a script halfway.
- **`jq` keeps the order of names,** as jq does, so that changing one value of a file moves nothing else.
- **What the tree can't hold** is said plainly. EVS has no owners, modes or device files, so `chown`, `chgrp`, `mkfifo` and `mknod` answer that, and `chmod` takes only what lets a file be read and run (`+x`, `755`, `644`), which every file here already is. A mode that would hide a file is refused, so that no script thinks it did. `shred` names what really erases (`ur evs erase`), and `ln` makes symbolic links alone.
- **What needs a real machine** isn't here: `ps`, `kill`, `nice`, `nohup`, `chroot`, `stty`, `mount`. Each names `--enclave`.

**Where a name is both,** the plain word is the Unix command, since that is what a script means, and `ur <name>` is always ours. They are `find`, `id`, `install`, `mount`, `logout` and `history`. A plain one that reads like ours says so: `find release notes` answers that there is no such path, and names `ur find`. A check fails the build when a new `ur` command takes a Unix name that isn't on this list.

**`go` is the bundled Go** (CO-241, §58): `go build` and `go run` are `ur go build` and `ur go run`. They take the forms a model types from habit: `go run .`, `go run main.go`, `go build -o app.wasm ./cmd/app`, with `/evs` and `/tmp` paths. What ours doesn't do yet, such as `go test`, says so and names `--enclave`.

**The person's own commands stay theirs.** `login`, `approve`, `keychain` and the like are found, and answer as they do for an agent today.

**A missing command can be reported** (CO-235), so that we know what to add. `ur bash --missing=on` turns it on, for the session or, from the person's own terminal, for new ones. `ur bash --missing` shows what waits and what was sent. It starts off. The first time a command is missing, the person is offered it in one line: "Tell URnetwork which commands were missing? Only their names." An agent can't turn it on.

- **What is sent:** the name, and how often, once a day. Never an argument, a script, a path, the session, the person or the network, and the request carries no token.
- **Only names that are public already.** A name can be private: `./acme-payroll.sh`, or a password pasted in the wrong place. So a name is sent only if it is on the list of known commands that ships with `ur`, taken from the packages of Debian and Homebrew: 59,030 names, 260 KB. Any other, and any with a slash in it, counts as "other". The api checks each name against the same list again.
- **The person can see it:** Settings lists what was sent, word for word.

#### 61.5 What a script may do

- **It stops at the first thing the person has to allow,** and says what waits. A loop can't ask a hundred times. In our Harness that one command then runs by itself once it is allowed, and its result comes as a message (§34.6). The script isn't run again, since that would do its first commands twice (found while building).
- **What any command reads marks the whole run,** as one tool call would (§7.6).
- **No secret here.** A stand-in is filled only in an enclave (§37.16), so a script that holds one is refused and names `--enclave`.
- **Limits, all settings:** 60 seconds, 1 MB of output of which the model sees the ends, 64 MB of memory on a phone, and nothing left running after it ends.

#### 61.6 `--enclave`

Without it, a script runs here: `ur bash <script>`, `ur bash -c <script> [<name> [<argument>...]]`, `ur bash <file> [<argument>...]`, or the script on standard input. One that asks the person for a value (`⟦ask:`) names `--enclave`, and runs nothing.

`ur bash --enclave[=<name>] <script>` is today's `ur bash` (§37.16): real bash in the person's enclave, their agents' enclave where none is named, with `python3` and the rest.

- **It never goes there by itself.** A machine costs money, and the script's text leaves the device.
- **The paths are the same:** `/evs/<name>` there is `/evs/<name>` here.

#### 61.7 Where agents get it

| Session | What it has |
|---|---|
| our Harness on a device, a phone or a page | a tool that is this, named `ur_bash`: what the code and the records say of `bash` is true of an enclave's real one alone. Whether it takes the `ur` tool's place in a weak harness is the bench's to say |
| our Harness in an enclave | real bash, as now, with EVS at `/evs` |
| Claude Code, Codex and others | their own bash, from which `ur bash` can be called |

**What it reaches there** (found while building). `/evs`, with the guard and the grants of the agent's own file tools; the agent's workspace as `/tmp`, so that what one tool makes the next one finds (on ur.io's page a folder in its memory); and every command of the `ur` tool, each run as a call of its typed tool, so that a script can do nothing that the tools can't. A Git repository is read at `/evs/<name>` and changed in the agent's workspace, where it has its files already. `/evs/mail` isn't there: the agent reads mail with its mail tools.

**When a command needs the person** (found while building). It waits by itself, the script ends there, and what it had printed is kept. A yes runs that one command and not the rest of the script, which nobody was shown.

**On ur.io's page** (found while building). A page has one thread, and an endless loop never gives it back, so not even the script's own time limit would come. The shell therefore stops for a millisecond every 20, and nothing else on the page waits longer than about 0.2 s. `awk` isn't there yet: its interpreter asks nobody during a loop. A range of more than 1,048,576 words, such as `{1..10000000}`, is refused before the script begins, everywhere.

**The tools take names too.** `evs_read` and the rest take a repository's name or its id, in the Harness and over MCP, so what `ur bash` prints can be handed to them.

#### 61.8 The rule it changes

CO-6, R-HARN-4 and IC-36 say that no agent on a person's device runs a shell or starts a process. It becomes: **no agent on a person's device starts a program, or reaches a file outside EVS and its session's scratch space. A script runs inside sidecar and calls only sidecar's commands.** Sidecar's own Go compiler stays the one exception.

#### 61.9 Questions

All decided by the owner on 2026-12-28 (CO-231, CO-232).

| Question | Decided | Recommended |
|---|---|---|
| Q-SHL-1. Are repositories that hold passwords, keys and the network's settings visible? | yes, by name and locked | left out |
| Q-SHL-2. Does an agent see all of EVS? | all it may read | the same |
| Q-SHL-3. When do a script's writes land? | right away, or together between `buffer` and `sync` | together, when the script ends |
| Q-SHL-4. Is it in the first release? | yes | right after it |
| Q-SHL-5. How does the report of missing commands start? | off, offered when it helps | the same |
| Q-SHL-6. Do agents on ur.io's page have the shell? It takes 6.3 MB of the page's 200 (2026-12-29) | yes | the same |

#### 61.10 Risks

| Risk | Answer |
|---|---|
| A model expects all of Linux and wastes turns | "not here" always names what to use, and the bench compares it with the typed tools before it replaces any (§42.9) |
| One script reads everything and a planted instruction sends it out | the run is marked by what it read, and sending still asks |
| The names of password and key repositories reach the model, and so its provider (Q-SHL-1) | nothing inside them does. A person who minds a name can change it |
| Many small writes make many pushes | `buffer`, which the tool's own description names for work on several files |
| `rm -rf` in the wrong place | 61.3's limit, and history |
| Our small tools differ from GNU's | each is tested against the real one over the same inputs |
| The interpreter is one person's project | BSD-licensed, about 24,000 lines, pinned and copied in as our other third-party code is |

#### 61.11 Alternatives considered

| Alternative | Why not |
|---|---|
| `ur sh` beside today's `ur bash` | two names for one idea; the owner prefers one (CO-229) |
| The computer's own bash | it can do anything the person can, and phones and pages have none |
| EVS mounted as a real disk | needs a driver on each system, and no phone or page takes one |
| Real Linux tools compiled to wasm | tens of megabytes, and each would still need our checks |

#### 61.12 Order

All before the first release.

1. The tree over EVS, read-only, with `ls`, `cat`, `find` and `grep`.
2. The interpreter with the small file tools, measured in the Harness against the typed tools.
3. Writes, `buffer` and `sync`.
4. `--enclave`, `/evs` there, and the changed texts.

### Changes to the current text

1. **CO-6's rule** in R-CCTX-6, R-HARN-4, IC-36, §7.5 and §42.7, as 61.8 words it.
2. **§37.16.** "`ur bash` runs only on enclaves" becomes "with a stand-in, `ur bash` runs only with `--enclave`".
3. **§15.1, §20.10, §32.4.** The commands, the `bash` tool, and `grep` at the command line (CO-227).
4. **`evs_repos`** names secret repositories, locked, as `ls /evs` does, so the two agree.
5. **The core skill and `sidecar-enclaves`.** Their lines on `ur bash` gain `--enclave`.

### Tests

| Test | Priority | It holds when |
|---|---|---|
| **SHL-1. No program, no disk** | P0 | Over a corpus of scripts, no process starts and no file of the computer outside `/tmp` is opened, by a watch on both. In our Harness, `/tmp` holds nothing of another session or program, and no link or `..` leads out of it |
| **SHL-2. All of EVS** | P0 | `ls /evs` lists every repository the session may read, and the locked ones. A file in each is reached by `cat`, `find` and `grep -r` from `/evs` |
| **SHL-3. What is locked** | P0 | A secret repository shows by name alone. Its files' names, sizes, dates and content are in no output, error, search result or completion |
| **SHL-4. Looking costs nothing** | P1 | `ls -R /evs` and `find /evs -name` over 100,000 files fetch no file's content |
| **SHL-5. No lost edit** | P0 | A file changed elsewhere during a script is never overwritten, and the script says which, with a buffer and without |
| **SHL-10. `buffer` and `sync`** | P0 | Without a buffer, each file is on another device before the script ends. With one, nothing is until `sync`, and then all of it in one push for each repository. A script that ends or fails inside a buffer changes nothing |
| **SHL-6. One question** | P0 | A loop of ten sends stops at the first, with one approval waiting |
| **SHL-7. Never by itself** | P0 | No script reaches an enclave without `--enclave` |
| **SHL-8. Secrets** | P0 | A script with a stand-in is refused here, and no value is ever in a variable |
| **SHL-11. Only a known name leaves** | P0 | With the setting off, nothing is sent. With it on, a missing `ffmpeg` with a canary as its argument sends `ffmpeg` alone, a missing `./canary.sh` sends "other", and no request holds a token |
| **SHL-13. Mail by thread** | P1 | Two messages of a conversation and one of another with the same subject and day are in two folders, named by the day and subject of each first message. A later answer changes no name. A write or `rm` there is refused, and an agent's shell gets no mail that `ur mail` refuses it |
| **SHL-14. git in a folder** | P0 | In a Git repository's folder, a file changed, committed and pushed is on another device after the push and not before. Two agents' changes are in two copies. In any other, `git log` has a commit for each save |
| **SHL-15. Looking makes no clone** | P1 | `ls -Ra /evs`, `grep -r` and `find` over 100 repositories make no working copy, and print nothing of any `.git` but its name in `ls -a` |
| **SHL-12. Every `ur` command** | P1 | Each command that `ur help` lists runs in `ur bash` by its plain name, but for those of 61.4's list, and those run with `ur` in front |
| **SHL-9. As bash does it** | P1 | The corpus prints the same here and under GNU bash, but for what 61.4 leaves out |

### Research

- mvdan.cc/sh v3.15.0: its handlers were read and used in the trial of 2026-12-28. No papers were used.

## 11. Local models, and our own build of their engine (CO-255)

### The owner's words

> CO-255: "let's start a session optimization run for the qwen models in parallel to the gemma models. I think we should plan to have an optimized session context per model" and "i also think perhaps qwen should be our default local model" (2026-12-29). CO-263 replaced the second sentence the same day.

> CO-259, asked whether Bot should choose a private model by the kind of work by itself: "Yes, but ask before spending" (2026-12-29)

> CO-260: "i think we should fork the engine and use our patch. every patch needs a deterministic root cause test that fails without and passes with, to isolate the root cause failure, following connect/CODESTYLE.md" (2026-12-29)

> CO-263: "for english tasks, i tihnk the auto model selector should use bolt (requires confirmation). i think the default should be gemma. i think qwen is a good option for people to be able to manually select to try" (2026-12-29)

> CO-266, on an engine of our own that uses the graphics chip on every platform: "yes please do this if it makes it faster" (2026-12-30)

> CO-271, on LiteRT-LM's open issues #4641 and #5301: "go ahead and fix these on our fork with tests" (2026-12-30)

> CO-272: "`Apple's Neural Engine:` i want to use this on apple, the power savings is very important. if there is something similar on android i want to use it also", and later that day: "for simplicity let's table the neural engine for now and revisit that after launch. we can have a faster version at launch" (2026-12-30)

> CO-274: "the source should be a public fork, but i want to bundle litert-lm into sidecar. why can't it be bundled?" and "i want it bundled on all platforms" (2026-12-30)

> CO-282: "sounds good to include the fixes that speed up our engine with the goal of parity with google's version" (2026-12-30)

> CO-285, on five steps for speed: "this sounds good". CO-286, on four steps for memory: "sounds good". CO-287, on Google's open change #4356: "let's do it". CO-288, on the format of saved conversations: "sounds good. let's use the standard format" (2026-12-30)

> CO-290: "the model preparation and packaging we do […] needs to be put into a program at factury/localmodel/main.go so that we can record all the steps and optimizations. the localmodel program should compile into a binary that we send to a remote host to run the optimizations. it should include all the table layout changes etc" (2026-12-30)

> CO-304, on NVIDIA's second model that lets Bolt write faster: "we can ship it. move forward" (2026-12-31)

**Status.** Decided. None of it is on `sidecar` yet. The table under "Where it stands" says what is written.

### Summary

**Which model does what.**

| Model | Its part |
|---|---|
| Gemma 4: E2B on phones, E4B on computers | the default |
| Bolt, NVIDIA's Nemotron 3.5 Bolt E4B | what a network in English is recommended on a laptop or a desktop. The person confirms the download. This stays off until Bolt, with the repaired tools, has done at least as well as Gemma |
| Qwen3.5, 2B and 4B | for people who pick it by hand |

- **Each model starts with a text and tools of its own** (CO-255), tuned on that model alone. A model without one starts with the text that every local model gets. What all of them are told is the same.
- **Bot picks a private model by the kind of work** (CO-259). It chooses among the privacy labels that are on, says which model it took, and a pick of the person's own always wins. The first time a job needs a model that costs credits, it asks, and remembers the answer.

**The engine is ours to build.** It is Google's LiteRT-LM v0.21.0 (Apache-2.0) with a few small patches, for three reasons: faults that matter to us are open there, we want the graphics chip on every platform, and Bolt and Qwen need things that the released engine doesn't have.

- **One commit for each patch,** with a test that fails without it and passes with it (entry 15). A file in the fork, PATCHES.md, says for each what was wrong, which issue it belongs to, and when it can be dropped.
- **The source is a public fork.** It is to be public before the first release that carries this engine. It isn't yet.
- **The engine comes inside `ur`'s own download and inside each app** (CO-274). Only a model's weights are fetched later. It stays a file of its own beside `ur-engine`, apart from the person's keys, and is replaced together with `ur`. Each library is signed first, then its SHA-256 goes into the manifest, then `ur` is built.
- **The graphics chip where it is faster, else the processor** (CO-266). `ur doctor` says which one runs the model, and why.
- **Neural chips wait until after launch** (CO-272).

**Speed and memory.** The goal is Google's own speed (CO-282), with the same answers. A patch for speed is proven by counting what it saves, and timed beside that. One that brings less than 3%, or slows another chip, isn't kept.

- *Speed* (CO-285): work that follows the text that is there and not the context asked for; a long opening read once and saved; the kind of Apple chip told to the engine; Qwen's and Bolt's files built anew; cheaper rounds of guessing.
- *Memory* (CO-286): text sent to the graphics chip in small batches; no work on the empty part of the context; large tables read from the disk; the second copy of the weights let go.
- *Table rows asked for ahead* on Macs and iPhones (CO-287), kept only if our own measurement shows a gain.
- *Saved conversations* use Google's checkpoint format, with our encryption around it (CO-288): a key for each conversation, locked by the device's key, and nothing of the text in the clear.
- *Guessing ahead.* A small second model guesses the next words and the large one checks them all at once. Gemma's files bring theirs. Bolt's is NVIDIA's DFlash, under the OpenMDW-1.1 license, which goes beside the file with its origin (CO-304). It is on by default only if it is measured to be faster. Qwen's stays out until it is.

**One program prepares the model files** (CO-290), `localmodel` in our factury repository. It is a single binary that is sent to a remote host. Each model is a list of steps, each with its inputs, their SHA-256 and the proof that it worked. Each optimization, changed table layouts among them, has an entry of its own: what it changes, why, what it was measured to give, and what it could break. Every run writes a record.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| A start of its own for each model | on a branch. The tuning and the comparison are not finished |
| Bot picks the model | designed |
| The engine inside `ur`, the manifest and `ur doctor` | on a branch |
| The fork's first patches, #4641 and #5301 among them | written, each with its test. The check that takes every patch out and in again hasn't run over all of them |
| Builds of the engine | for Macs with an Apple chip only, not signed. Windows, Linux, Intel Macs, iPhone and Android are to be built and measured |
| Gemma's guessing ahead | on a branch and off, until the rule for long texts on E2B is in |
| Bolt's files and its second model | being converted |
| Speed and memory | in part written in the fork |
| `localmodel` | on a branch of factury |
| Bolt in English | on a branch, switched off (entry 22) |

### Where it goes

DESIGN-COMPUTE.md §6.5 (the engine, its files and the models), Q-INFER-2 and D-INFER-2, §60.7a (a start for each model), and for CO-259 Q-PICK-14 and R-INFER-3.

**What changes there:**

1. §6.5 has the engine downloaded at the first use of a local model. It comes with `ur` and with each app instead.
2. §6.5 keeps guessing ahead off beside copies of a conversation, for #4641 and #5301. With our build it may be on.
3. Q-INFER-2 has a second engine as the way out of a broken release. A patch in our fork is the first way now.
4. Q-PICK-14 has a run without a pick use the person's default, or the free local model. Bot may choose another private one, by CO-259.
5. The download of `ur` grows. Going by Google's libraries, compressed: 16 MB for macOS on Apple chips, 51 on Intel, 32 and 29 for Linux on x86-64 and arm64, 22 and 17 for Windows.

### Tests

| Test | It holds when |
|---|---|
| **Every patch** | its test fails on the engine without it, for the reason that the patch names, and passes with it |
| **Each local model has its own start** | an agent on a model gets that model's text and tools, and one without its own gets the common ones |
| **The same answers** | with guessing ahead and without it, for the same questions, each tool call is the same |
| **The engine is the pinned one** | `ur-engine` loads no library whose SHA-256 isn't the manifest's |

### Open

- Whether Bolt does as well as Gemma, and so when it is recommended in English.
- Which platforms are faster on the graphics chip. Only a Mac with an Apple chip has been measured.

### Research

- LiteRT-LM, its releases and its issues and changes #3165, #4356, #4641, #4983, #5046, #5202 and #5301: github.com/google-ai-edge/LiteRT-LM. No papers were used.

## 12. Local models on ur.io, by our own engine (CO-275)

### The owner's words

> CO-275: "you will need to build the web engine. i just checked with the other developer and it is not done yet" (2026-12-30)

> CO-281, asked whether ur.io uses Google's web version or ours: "i want to use our version on the web, since we are also adding support for qwen and bolt" (2026-12-30)

> CO-283: "it sounds like we need web versions for all the models" (2026-12-30)

> CO-284, asked whether the web should have one light model alone: "i want web versions of all the models, to use on non-desktop apps" (2026-12-30)

**Status.** Decided, for a version after the first release. Nothing waits for it. A trial in real browsers comes first, and nothing is built into ur.io before it passes.

### Summary

- **A page runs our build of LiteRT-LM** (entry 11), compiled for the browser, with the same patches as `ur` and the apps. Google's ready-made web engine is what we measure ours against. It never ships, and nothing falls back to it by itself. Where ours can't be built, the owner is asked.
- **Each model has two forms** (CO-284):

| Form | Who uses it | What it is made for |
|---|---|---|
| web | ur.io on a computer, the phone apps and the tablet apps | little memory: the weights in parts of their own, tables as small as the quality allows |
| desktop | the desktop apps and `ur` | quality |

- Where the web form is as good, one file serves both. The models are Gemma 4 E2B and E4B, Qwen3.5 2B and 4B, and Bolt.
- **A device is offered only what fits it,** by the memory that it has. A phone's browser still runs no local model (CO-48). The app does it there.
- **The page's engine holds no key** and fetches nothing from other companies, as DESIGN-COMPUTE.md §6.5 has it.

### What was tried

On one Mac with an Apple M1 Max, in Chrome 159, on 2026-12-30:

- Our build answers. With Gemma E2B it writes as fast as Google's build does with the same file: 61 tokens a second against 62, with a context of 8,192 tokens.
- A long context costs too much memory with the file that the apps use: over 8 GiB at 32,768 tokens, where the trial allows 6.5. The memory fixes of entry 11 are for this. The limit stays as it was set.
- The other browsers, Edge and Safari, have not been tried with our build.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| The trial, with its limits set beforehand | on a branch, `sidecartest/webenginetrial`. It is running |
| Our build for the browser | works in Chrome. Not part of any release |
| The web forms of the models | Gemma E2B's and Qwen 2B's load in Chrome. The others are being made |
| ur.io's part: the page's Worker, the downloads and the model list | in part on a branch, not joined to the page |

### Where it goes

DESIGN-COMPUTE.md §6.5, "In the browser", with D-INFER-9 to D-INFER-12.

**What changes there:**

1. D-INFER-9 and "In the browser" name LiteRT-LM's web engine. It is our own build of it.
2. "The apps' engine and GPU files keep one name, one file and one hash a model" becomes: each model has a web form and a desktop form, and they are one file where that costs no quality.

### Tests

| Test | It holds when |
|---|---|
| [SITE-2](INTEGRATION.md#site-2) | a private model answers in the browser |
| [SCOPE-15](INTEGRATION.md#scope-15) | the page uses one engine, for the models and for the safety check. The second half can't hold as things are (Open, below) |
| **The trial** | in Chrome, Edge and Safari, each model loads, repeats every digit of its numbers, calls tools rightly, stops when told to, and stays within its memory at each length of the context |

### Open

- **The safety check on ur.io.** Its small model has another format, which this engine can't run. As long as that is so, it is off on ur.io, and each act that a stranger's text could have led to asks the person.
- **What happens if only Safari fails.** The recommendation is that Chrome and Edge go on, and that the page says why in Safari and offers the app.
- **Which form of Bolt fits a browser.** Its desktop form is 7.2 GB, and a page has at most 4 GB of memory for the engine.

### Research

- LiteRT-LM's source at v0.21.0 and its published web package, `@litert-lm/core` 0.21.0. No papers were used.

## 13. Several sessions at once on one local model (CO-294)

### The owner's words

> CO-294: "running multiple sessions at once is most interesting for us. for example if the weights are loaded, can we add some small memory to get more throughpout, or pipeline?" (2026-12-30)

> On five steps to get there: "these sound good. when there is just one session, the speed should be comparable to what we have now" (2026-12-30)

> "the engine design will have to support adding multiple prompts at once, and async getting their output, rather than a synchronous call. the async mode will allow the parallelism and pipelining internally" (2026-12-30)

> Asked whether other agents should go on slowly while the person's answer is written, with about a fifth of the time: "accept recommendation" (2026-12-30)

> "can we keep the session header in memory always to just reuse?" (2026-12-30)

**Status.** Decided. The first two pieces are written in Go, on a branch. Not all of their tests have run yet.

### Summary

A local model's weights are large, and a conversation beside them is small. So one loaded model can serve several agents. Today it serves them one after another, and an agent that comes back from a tool has its whole conversation read again, because another agent's call closed it.

**Five steps, each useful alone:**

1. A conversation that waits is kept, and its next turn reads only what is new.
2. Sessions take turns in small pieces: a piece of a prompt, or a word.
3. Two sessions share the graphics chip: it works for one while the processor chooses the other's next word.
4. Several sessions go through the model in one step, with Gemma first.
5. The same for Qwen and Bolt.

**Prompts go into a queue, and each answer comes on a stream of its own.** Handing in a prompt returns at once. Each answer can be stopped, has its own deadline and priority, and one place inside decides who is next. So the callers don't change from step to step. The same form serves `ur`, the apps' own engine and the page's Worker.

**The rules:**

- **One session alone stays as fast as it is now.** This is measured before and after each step: the speed, the time to the first word and the memory. More than about 3% slower means that the step isn't done.
- **The person goes first.** While an answer to them is read or written, all other agents together have a fifth of the time. With nobody else at work the answer has all of it.
- **Kept conversations are bounded:** at most 8 beside the running one, in at most an eighth of the device's memory. A phone keeps one, of at most 512 MiB. When memory is short, other agents' conversations go first and the person's last. One that went is read again from its saved messages.
- **Networks never share.** What was read for one network is never handed to another, not even the same opening text.
- **The start of a session,** its text and its tools, is read once and copied for each new conversation. That is done only where the engine keeps the copies of that model apart. LiteRT-LM v0.21.0 doesn't for a model with a running state such as Qwen3.5 (issue #3165), so there each conversation is read whole. Our fork mends it.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| The queue, and conversations that are kept | on a branch, for `ur` and the apps. Not all of the tests have run |
| Turns in small pieces | written in the fork of entry 11, in part never run |
| Two sessions on one chip | designed. It is tried only if the chip is idle for at least 15% of a step |
| Several sessions in one step | designed |

### Where it goes

DESIGN-COMPUTE.md §6.5, "Sharing one model" and "The start of a session is read once", and Appendix K's K-11.

**What changes there:**

1. "One conversation per engine handle" goes. That rule was for issue #2807, which v0.21.0 no longer has.
2. K-11: a waiting agent keeps its conversation. It still waits for its turn between whole calls until step 2 is in.

### Tests

| Test | It holds when |
|---|---|
| **No words of another** | conversations side by side, each with a secret word of its own, never say another's, on every model |
| **Only what is new** | an agent that comes back from a tool has only the tool's result read |
| **Networks apart** | nothing that was read for one network is used in another |
| **One alone** | one session is within 3% of the speed, the first word's time and the memory that it had before |
| **A stop is one session's** | stopping one answer leaves the others going |

The tests of the Go code use a stand-in for the engine. The first and the fourth also run on the real models.

### Open

- Nothing for the owner. The figures of steps 3 to 5 are estimates until they are measured.

### Research

- LiteRT-LM's source at v0.21.0, its issues #2807 and #3165, and its changes #5314 to #5316, which run several sessions in one step for NVIDIA on Linux. No papers were used.

## 14. Tools that take the work, and show what they did (CO-261)

[TOOLSTYLE.md](TOOLSTYLE.md) holds the rules that came out of these decisions, 16 of them. It is what a tool is built and reviewed by. This entry has the words behind the rules and says what is built.

### The owner's words

> CO-261: "again following postels rule, our tools should be able to read ur://... or /evs/... or /... as the same path" (2026-12-29)

> CO-264: "again, the final session and tool calling tests should be kept as end to end tests, which help us catch regressions in the tool chaining and session context. our evs path should be called an "evs path" and the docs should list all the forms it can take. We should standardize how dates are formatted, ids are formatted, etc. the /mail/<thread name> has a date and even that should format the date standard" (2026-12-29)

> CO-267, on three proposals: show what just changed, never answer for the person, suggest the next step: "go ahead with all of these. the search offering nearby matches with stats on how much they match would be very useful given we likely have that data from the search pass" (2026-12-30)

> CO-269: "understood but i want us to try to get as close to 100% as possible. i do think that the more we clean up the output and improve the tools, the better the model will get. […] if this is from a search output, perhaps we need to make sure we include the column headers in the search output" (2026-12-30)

> CO-278, on preventing a mistake in place of explaining it: "yes our tools need better input and error checking. what are the areas we can improve?" On who counts as an agent: "this is fine. it makes sense that the `ur bash` session is marked as agent or not". "perhaps in agent mode, whole word should be the default?" (2026-12-30)

> CO-280: "shouldn't every change in agent mode provide a summary of what changed, including when nothing changed?" (2026-12-30)

> CO-289: "being too specific for the counts would lead to really complex designs to cover all use cases. if there is no plan perhaps we do something more generic like show files read/written/still open, tools called, approval counts" and "the app harness uis should show this status info also" (2026-12-30)

> CO-302: "i agree tha tsuggestions should match the input style for paths, ids, dates, etc." (2026-12-31)

> CO-303: "i think we should extract a style guide from the input and apply it to all output. that goes gainst postel's rule of a single canonical output, but i think it fits how the model works better" (2026-12-31)

> On the style guide itself: "create sidecar/TOOLSTYLE.md as the tool style guide. The rule that the output should match the style of the input should be the first rule in it." and "add agent mode and edit summaries and suggestions to sidecar/TOOLSTYLE.md" (2026-12-31)

**Status.** Decided. TOOLSTYLE.md is on `sidecar`. Most of the code that follows it is not.

### Summary

- **A path in any of its forms is one path.** `/evs/boat/log.md`, `evs/boat/log.md`, `/boat/log.md` and `ur://boat/log.md` name one file in every tool. It is called an evs path, and `ur help paths` is to list its forms. Rights, approvals and the record go by the file that it names, so no way of writing a path gets around a rule. Where a path could mean two files, a read takes it as it is written, and a change is refused with both named.
- **The form of the answer is the caller's** (CO-303). CO-253 and CO-264 gave each thing one written form. That form is now for what the input doesn't show, and for what programs or other people read.
- **An agent's change is summed up,** with the lines that went and came, also when nothing changed (CO-280). The summary goes by the files as they are afterwards.
- **A change is looked at before it is made** (CO-278). In an agent's session, replacing `4` leaves `41` alone, and the answer names what was left with the command that takes it too. Whole words didn't become the default: counted over recorded sessions, that would have hidden lines that were wanted. Whole numbers did, for changes only.
- **A search in vain says what is near** (CO-267): which files hold how many of the words, the nearest spelling, and an older version of a file that still has the text. It comes from the pass that ran, and never from a file that the caller may not read.
- **A table's line comes with its columns** (CO-269), and files that look alike with what sets them apart, such as their number of rows and their first and last day.
- **A run without a plan shows counts** (CO-289), in the apps and in the terminal: "12 files read · 3 written · 1 open now · 41 tool calls · 1 approval waiting". The Harness counts them. No model reports them or reads them.
- **An agent's session is marked once, as it starts** (CO-278). A person who types gets the real commands' behavior.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| TOOLSTYLE.md; one reader and one writer for paths, ids and times (CO-252, CO-253) | on `sidecar` |
| The final check knows a file by any form of its path | on `sidecar` |
| Every form of an evs path in every tool | on a branch |
| What changed, what is near, columns, files that look alike | on a branch |
| The look before a change, whole numbers, a summary after every command that can change something | on a branch |
| The counts | on a branch, for the Harness and the terminal. The apps' line is still to come |
| The caller's style: suggestions first, then all other output | begun on a branch |
| `ur help paths`; the mailbox's folders by day (`2026-12-19-lamps-for-saturday/`) | designed |

### Where it goes

DESIGN-COMPUTE.md §31.5 (all tools), §32 (searches), §61.4 and §61.7 (`ur bash`) and §34.12 (the counts); DESIGN-UI.md for the line with the counts.

**What changes there:**

1. §31.5, "One written form for each thing", becomes the form that is taken when the input shows none (CO-303).
2. §31.5 writes times in UTC. They are in the network's time zone (entry 22).
3. §61.2 names mail folders `20261219-…`. They are `2026-12-19-…`, and a message is `2026-12-19-09-00-ines-alder.eml`.
4. §61.2 has `grep -r` ask the search index, and §61.4 has it read every file. The second is right, and it is what the code does.

### Tests

| Test | It holds when |
|---|---|
| **One path in every form** | each tool that takes a path reads, writes and refuses the same for all its forms. The list of tools is the tools' own, so a new one can't be left out |
| **A tool shows what it did and what is near** | a change and a search in vain answer as above, and the real commands' own output stays the same to the byte |
| **Every change is said, and that there was none** | a command that can change something and says nothing fails the test |
| **An agent's change is looked at first** | nothing is half done, and a person's session has the real `sed` |
| **A run without a plan shows what it did, in numbers** | the counts are right for a run, its sub-agents and a run that goes on later |
| **Whole sessions** (CO-264) | recorded chains of calls are played again without a model at every build. The scenarios with a real local model run before a release |

### Open

- Amounts in other units, "30 minutes" for a search that asks for `0.5 h`: to be shown beside a result, never as one, and only if it helps on tasks that it wasn't made for.

### Research

- Recorded sessions of our own were counted. No papers were used.

## 15. The tools first, and a test for every failure (CO-268)

### The owner's words

> CO-268: "i want our first goal to be to get bolt to 100% success on the tasks with general tool fixes, and then we can do the brnchmarks with gemma. using broken tools for the benchmarks is just a waste of time" (2026-12-30)

> CO-269, on how to read a failure: "for each failure, i want you to do this step by step analysis of the inputs and outputs of each tool call to make sure we don't miss anything" (2026-12-30)

> On all failures, without a number: "Add deterministic root cause failure tests for all failures so that we can prevent regressions, following connect/CODESTYLE.md" (2026-12-30)

**Status.** Decided, and how the work is done since. Bolt doesn't pass all practice tasks yet, so the comparison of the models hasn't begun again.

### Summary

**The order.** A small local model shows the faults of our tools sooner than a large one, which works around them. So the tools are mended until Bolt passes the practice tasks of `bench/session` three times in a row. Then the models are compared.

- **A mend is general.** It helps a kind of call for anybody's files. No code, text or answer knows a practice task, and a test looks for that. Tasks that the menders never see show whether it holds.
- **Not by easier tasks,** longer limits, more tries, or a text that tells the model the trick.
- **Every failed run is read call by call:** what went in, what came out, and what the answer should have said.

**The rule for every failure of ours,** wherever it is found: a tool, the shell, git, the engine, the tunnel, an app or the site. CODESTYLE.md in the `connect` repository has the rule under "Bug fixes" and "Tests". In short:

1. No mend is done without its test. The test fails before the mend and passes after it, and both are seen: the mend is taken out, and the test fails for the right reason.
2. It tests the cause where the fault can be seen. For a tool that is the call as the model wrote it, by the real way in, and then the whole answer and the files as they are afterwards.
3. Nothing in it is left to chance: no model, no network, no sleep, no clock but the test's own. An order of events is forced and not hoped for.
4. Sibling commands and other systems are looked at for the same thought, and go into the same test.
5. One sentence above the test says what went wrong for a person. The data is made up.
6. A mended test needs no test of its own. A model's own mistake isn't a bug, but what our tool answers to it is tested.
7. A finding on security that isn't mended yet stays out of public branches, its test too.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| The rule in short, for tools | on `sidecar`, TOOLSTYLE.md rule 16 |
| The mends of what was found on `sidecar` itself, with their tests | in part on `sidecar`, the rest on a branch |
| The practice tasks, the runner and the other mends with their tests | on branches |
| A test for every failure found before the rule | being written. Some causes have none yet |

### Where it goes

DESIGN-COMPUTE.md §31.4 (the bench) and §60.7a, and INTEGRATION.md for the sessions with a real model (CO-247).

### Tests

| Test | It holds when |
|---|---|
| **No text of ours knows a practice task** | no name, number or sentence of one is in any text, code or answer that ships |
| **The practice tasks are sound** | each can be solved by the tools alone, and its judge tells a right result from a wrong one |

### Open

- When the comparison of Gemma, Bolt and Qwen runs. It waits for the tools.

## 16. Git and repositories in an agent's hands (CO-273)

### The owner's words

> CO-273: "each `/evs/<name>` should have a `/evs/<name>/.git/...` so that the `git` command works in the `/evs/<name>` dir", "i'm talking about our bundled git and run in `ur bash`" and "i mean if our git sees a .git/config with a ur:// repo, it can reolve that repo internally. that is the basic change to the git command". Later that day: "git should look in the parents all the way up to the root for .git" (2026-12-30)

> CO-276, asked of a new repository whether an agent should be able to ask for it: "Agent asks, you approve (Recommended)" (2026-12-30)

> CO-279, of agents that were told to push seldom: "i don't see why pushing frequency matters for us. we buffer everything in evs so this doesn't matter" (2026-12-30)

> CO-292, on three things that agents stumbled over, a line that no tool could add, a file that was emptied by the command that reads it, and "Permission denied" for a change in a Git repository: "yes fix these" (2026-12-30)

**Status.** Decided. git in a folder of `/evs` is on `sidecar` as CO-244 has it. What this entry adds is on branches.

### Summary

**git finds the repository by itself** (CO-273). In `/evs/plum` and in every folder below it, our git reads `.git/config`, sees the `ur://` address there, and asks EVS for that repository, by the caller's own rights each time. A config that an agent wrote, or that came with a clone, opens nothing that the caller may not read.

**An agent's run has one working copy of a Git repository.** Its first change or first git there makes the copy, and from then on every tool of the run sees the same files. Nobody else sees them before `git push`. A run that would end with changes that nobody else has is told so once, with the command that is missing.

**An agent may ask for a new repository** (CO-276). `ur repo create attic` shows the person a card with the name and what it is for. `mkdir /evs/attic` and `git init` do the same where the person's own words have that name or ask for a new repository. Any other name is refused at once, so a mistyped path makes nothing. The person alone makes it. The command waits for the answer (entry 17).

**A push to an outside host is kept until the person answers** (CO-279):

| Moment | What happens |
|---|---|
| the agent pushes | the commits are kept, encrypted, in the agent's own repository. The command ends well, and says that the host doesn't have them yet |
| it pushes again | the card shows the newest state of that branch. There is one card and one notification for a branch |
| yes | exactly what the card showed is sent, also when the run is over. If the host's branch moved meanwhile, nothing is sent |
| no | nothing is sent, and the agent hears it |
| no answer in 7 days | the push is listed under "Left open", where it can be asked again or dropped |

**The three things of CO-292:**

- `edit` can add a line after another one or at the end, without writing the file anew.
- In an agent's session a command may write the file that it reads. `sort list.txt > list.txt` sorts it, where every Unix shell empties it. If the command fails, the file stays as it was. A person's own shell stays as bash is, and says why the file is empty.
- A Git repository that an agent only looked at before can be changed as any other. The working copy is made at that moment.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| git in a folder of `/evs` (CO-244), and that a working copy with work of its own is never removed | on `sidecar` |
| git by the folder's `.git/config`, and one working copy for all tools of a run | on a branch |
| A new repository by request | on a branch |
| The three things of CO-292 | on a branch |
| Kept pushes | on a branch. No test has run |
| The apps' part of the cards | to be built |

### Where it goes

DESIGN-COMPUTE.md §61.2, §61.3 and §61.7 (the folder, the working copy, new repositories), §57.3 with a new §57.3.1 (kept pushes), §16.3 and §31.5; design/source for DESIGN.md §11.11.

**What changes there:**

1. [Owner decision 1176](DESIGN.md#od-1176) refuses agents a new repository. For this one act an agent may ask now, and the person alone makes it.
2. §57.3 has the push's call wait for the answer. It ends at once, and the push is kept. That what is approved is what is sent (R-GITH-6) stays.
3. §61.2's working copy is one for each agent's run. It is the same one for the file tools, the shell and git.

### Tests

| Test | It holds when |
|---|---|
| **git in a folder** ([SHL-14](INTEGRATION.md#shl-14)) | a file changed, committed and pushed is on another device after the push and not before. git works from a folder below too |
| **An agent asks for a repository** | nothing is made before the yes. One yes makes one, and a no makes none |
| **A push is kept until its person answers** | what is sent is what the card showed, also after a restart |
| **One card for a branch** | a second push changes the card, and tells the person nothing twice |
| **A command that writes the file it reads** | the file has the result, or is as it was |
| **An edit adds a line** | nothing else in the file changes |

### Open

- What `/evs/plum` is inside an enclave. Nothing of the working copy is built there.
- **CO-300** is given out. It is written down here when it is built.

## 17. Commands that wait for the person, and runs that nobody watches (CO-301)

### The owner's words

> CO-301: "th alternative to telling the model to wait is for the tool to just block until it has permission. yes would continue, no would exit with error, timeout would exit with error. would that be easier?" Asked how long, where nobody is there: "Up to 24 hours (Recommended)" (2026-12-30)

> CO-298, asked whether agents should lose the tool for asking questions in runs that nobody is watching: "accept recommendation", which was yes (2026-12-30)

> CO-299, asked whether a scheduled task should finish right away when only its push is waiting: "Finish right away (Recommended)" (2026-12-30)

> CO-278, on questions that a model overlooks: "if bolt ignores these confirmation prompts, are there other places we do a confirmation prompt where we could have better rules instead?" (2026-12-30)

**Status.** Decided. Written on branches. The tests of the waiting are waiting for their turn, and those of CO-298 and CO-299 haven't run.

### Summary

**A command that needs the person's yes stands still until it has it** (CO-301). Until now the call ended, and the model was told to go on with other work and wait for a message. Models then went on as if the thing had been done, or did it twice. Now the tool waits, and the model has nothing to plan:

| Answer | Exit code | What follows |
|---|---|---|
| yes | 0 | it is done, and the script goes on with its next line |
| no | 1 | one line says what wasn't done |
| none within 24 hours | 124, as `timeout` has it | nothing is done, and the request is closed. A later yes does nothing |

- **The run's time and turns stand still** meanwhile, and so do the limits of the script and of `timeout`. The graphics chip and the conversation's memory go to others. The run's line says "waits for you: …", and the card says until when it can be answered.
- **Others go on:** the run's other agents, its background jobs, and what a script puts behind `&`.
- **The same command again** waits on the same card. One yes does the act once. A no holds for the rest of the run.
- **Where it can't go on waiting** in its place, the script ends with 1 and says what is done and what didn't run. That is so when the person writes to the agent, when sidecar restarts, when a phone closes the app, or when another maker's harness stops the command. The request stays open for the rest of its 24 hours. What the person writes is never taken for the yes. This point is the lead's answer, open to the owner's word.
- **In a harness of another maker** the command waits too. It says at once, in one line, what is being asked, and that the model needn't ask again.
- **A change held as a likely mistake** (entry 14) isn't a permission. It is told at once, since the model can put it right by itself.

**In a run that nobody watches the agent can't ask** (CO-298). It doesn't have `ask_person`, and its opening note says that nobody is there. It does all that needs no answer, leaves what only the person can decide, and names that in its last message. Once the person opens the run and writes, the agent has the tool from that prompt on.

- Runs of an app's agent, or of one that was opened at a terminal, keep the tool while the person is away. A question then decides nothing: the answer is that nobody is there, and it names none of the options as chosen.
- What a file, a mail or a page asks to have deleted waits for the person (TOOLSTYLE.md, rule 15).

**A scheduled run ends when only its push still waits** (CO-299). It reads "Done, push waiting for your yes". The push is kept for 7 days (entry 16). Any other act that needs the person holds the run for up to 24 hours, or for the schedule's own limit where that is shorter.

### Where it goes

DESIGN-COMPUTE.md §34.6 with D-PAR-2 (calls that wait), §29.10 (schedules), §33.5, §33.8 and §33.16 (questions), §61.5 and §61.7 (`ur bash`), and Appendix K.

**What changes there:**

1. D-PAR-2, "Parked, not waiting": a call that needs the person's yes waits where it was made. Parking stays for what can't wait there, and for what is parked from the start: a push to an outside host, a file that the person edits, a secret that they type, the review of a delivery, and later work with a time limit.
2. §61.5 has a script end at the first act that needs the person. It goes on after the yes.
3. Q-INTENT-1 (CO-66) has a run without anybody take the recommended answers and list them. It takes none (CO-298). Runs with somebody there are as before.
4. CO-51 and CO-68 have a scheduled run wait for every act. A push to an outside host doesn't hold it any more (CO-299).

### Tests

| Test | It holds when |
|---|---|
| **Yes, no and time over** | each ends as in the table above, on a clock of the test's own |
| **Three lines, one press** | a script that makes a repository, moves a file into it and edits it there is done after one yes |
| **A restart while it waits** | the act is done once or not at all |
| **The same command twice** | there is one card, and one act |
| **Nobody to ask** | a run that nobody watches has no `ask_person`, and has it from the prompt on at which the person is there |
| **No answer is no choice** | a question that nobody answered names no option as chosen, to the model, in the result and in the record |
| **A scheduled run ends while its push waits** | the run is done, and a yes in the next 7 days sends the push |

### Open

- Nothing for the owner.

## 18. Mail that an agent sends (CO-296)

### The owner's words

> CO-296: "yes" (2026-12-30). The question was: "should an agent you're chatting with be able to send a mail once you approve it? Today only agents that were started specifically for mail can; any other agent can only write the text, and you send it yourself. I recommend yes: you'd see a card with the recipient, subject and full text, and nothing goes out until you press Send. If you're not there, the mail stays unsent."

> CO-297, asked whether Claude Code, Codex, Grok and Antigravity should need a press for every mail: "one mail approval per session" (2026-12-30). A press for every mail was the recommendation.

**Status.** Decided and built, in the core and in every app (2027-01-01).

### Summary

| Who asks | When the person is asked |
|---|---|
| an agent of ours, on any model | for every mail |
| a connected harness, such as Claude Code | for the first mail of a session. After that, mail to members of the network and to approved recipients goes without a press |
| a connected harness, to somebody new | the first time. The card says that the yes also approves them for later mail |
| a connected harness, once its session has read a stranger's words | each time |

**The card shows the whole mail:** the sender, To, Cc and Bcc apart, the subject, the full text, and each attachment by name and size. What is sent is what was shown, to the byte. A mail too long for the card isn't asked about; the text can go along as a file.

- **Nothing goes out without the press.** Until then the mail is a draft of the person's. It stays there after "Not now", and where nobody answers. The agent says that it wasn't sent.
- **One card at a time** for each agent.
- **Where the first yes of a session covers its later mail,** the card says so before it is pressed, and "Send only this one" stands beside "Send". A session that is started again, or gone on with, asks again. The person can take the yes back on any of their devices.
- **Who is new on the mail is remembered** ([owner decision 1750](DESIGN.md#od-1750), 2027-01-02). The card says so before it is pressed. It counts from a device other than the agent's or with a presence key. The unlock of the agent's own computer covers the one message, and so does a yes to mail that goes through a paired device. The person can take somebody off the list.
- **MCP and the shell are one way:** `mail_send` and `ur mail send` go by the same yes.
- **Agents whose launch named `mail_send`,** which were started for mail, keep the rules that they have.

### Where it stands (2027-01-01)

| Part | State |
|---|---|
| Our own agents, connected harnesses, and `ur mail send` in a script | built |
| The card in the apps | built for Android, iPhone, Mac, Windows, Linux and ur.io (D-UI-182) |

### Where it goes

DESIGN-COMPUTE.md §23.4, §7.12, §34.6 and §61.4, Appendix K (K-29, K-146), and design/source for DESIGN.md §16.5, §16.6 and §16.8.

**What changes there:**

1. [Owner decision 280](DESIGN.md#od-280) lets a harness's session mail members and approved recipients without a press while it has read nothing untrusted. The first mail of a session needs one now.
2. [Owner decision 613](DESIGN.md#od-613) lets `mail_send` ask for several mails at once by `uses`. That goes. The session's yes has its place.
3. §23.4 offers `mail_send` only to agents whose launch named it. Every local agent may ask.

### Tests

| Test | It holds when |
|---|---|
| **An agent asks to send a mail** | nothing goes out without a press, and what goes out is what the card showed. A draft that the person changed meanwhile isn't sent by the press |
| **A connected harness asks once a session for its mail** | the first mail waits, the next to a member goes, one to somebody new asks, and so does every one after a stranger's words and in a new session |

### Open

- Nothing for the owner.

## 19. `ur calc` and `curl` (CO-270)

### The owner's words

> CO-270: "also we should probably have a calculator tool `ur calc ...` that can compute math expressions, and if the operator is missing, give a listing of all the supported operators, e.g. `mean(...)` maybe mean is missing" (2026-12-30)

> On a port of `bc` in its place: "oh wait i like your proposal better". Then: "having a calc that understands tabular input by default is really useful, and i like being able to refer to column names and ranges like excel", "`amount2:amount11` should work also" and "i like calc being a subset of excel with some additional ability. that is how we should message it" (2026-12-30)

> CO-291, on `curl` in `ur bash`: "yes. support as much of curl as is reasonable" (2026-12-30), and "`ur curl` also works?" (2026-12-31)

**Status.** Decided. Both are written on branches. `ur curl` is being added.

### Summary

**`ur calc` is a subset of Excel, and more.** Both halves are always said.

- *As in Excel:* functions by Excel's names with Excel's answers, and cells and ranges by letter, `C2:C11`. What it takes gives the answer that Excel gives. Where Excel and a calculator would read a formula in two ways, such as `-2^2`, it is refused with both spellings.
- *Beyond Excel:* a column by its header, `sum(price)`, and a range by it, `price2:price11`; `where`; a row for each group with `--by`; several files as one table; and CSV, TSV, Markdown tables, JSON lines and plain numbers, from files or a pipe.
- *Exact:* numbers are decimals of any length, so 0.1 + 0.2 is 0.3.
- *What isn't there is answered with what is:* an unknown function with the nearest one and the list of all, and a wrong column with the columns that there are.
- *Beside the number* it says what bears on it: which row it took for the header, which cells it passed over, and how many rows and days each file has.
- `bc` stays in `ur bash` as GNU's, to the byte.

**`curl` is curl 8 for HTTP and HTTPS** (CO-291): its options, its output, its messages and its exit codes. `ur fetch` gives a page as text, and `curl` gives the bytes.

| Who | A read (GET, HEAD) | A send (a body, a form, an upload, any other method) |
|---|---|---|
| a person at their terminal | at once | at once |
| an agent of our Harness | by the rules of `web_fetch`, which it shares | one card, one yes, one request |
| a connected harness, by `ur bash` | at once, with the session marked as having read from outside | refused, with what works in its place |

- The card shows the method, the whole address, each header and the beginning of the body. What looks like a password or a token is said by its length and never shown or recorded. One yes sends exactly those bytes, once.
- An agent reaches no address of this computer or of the network around it. A person's own `curl` does.
- A proxy, a certificate of one's own, `-k` and other protocols are refused, each in one line.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| `ur calc` | on a branch. It lacks `.xlsx`, times, and lookups between tables, and says so |
| `curl` in `ur bash` | on a branch |
| A `curl` that waits for the yes in its place (entry 17) | on a branch, not tested |
| `ur curl` | being added |

### Where it goes

DESIGN-COMPUTE.md §61.4 for both, and a new §22.14 for `curl`.

**What changes there:** §61.4 has `curl` answer with the name of `ur fetch`. It runs.

### Tests

| Test | It holds when |
|---|---|
| **A calculator that never guesses** | the examples of Microsoft's pages for each function give Microsoft's answers, and what could be read in two ways is refused |
| **`curl` as curl does it, and one card for what an agent sends** | the output is curl's to the byte, no request leaves without its rule, and one yes sends one request |

### Open

- Signing in by `curl` to a tool that Bot put online (entry 21) comes later.

### Research

- Microsoft's pages on Excel's functions; GNU bc 1.07; curl 8. No papers were used.

## 20. A Go app opens a file by its path (CO-277)

### The owner's words

> CO-277: "the ur bridge in go apps should support a basic file read and file write using the evs path spec, e.g. open('/evs/blah/b', 'r') or open('ur://blah/b', 'r'). it should support all the standard evs path variants" (2026-12-30)

**Status.** Decided. Written on a branch.

### Summary

`ur.Open` opens a file of EVS by its path, for reading or for writing. What it returns is an ordinary Go file, so `csv.NewReader`, `io.Copy` and `fmt.Fprintf` take it.

```go
in, err := ur.Open("/evs/family/visits.csv", "r")
out, err := ur.Open("ur://family/count.txt", "w")
```

- **The modes** are those of `open` elsewhere: `r`, `w`, `a`, `x`, and each with `+`. No mode means `r`.
- **The paths** are every form of an evs path (entry 14), read by the one reader that all tools share. A path without any of them, `notes/a.txt`, is a file of the app's own source folder. `ReadFile`, `WriteFile`, `Remove`, `ReadDir`, `OpenFolder` and `Watch` read a path in the same way.
- **Writing is one push, at `Close`,** on the version that `Open` read. Where somebody wrote the file in between, `Close` returns `ur.ErrConflict`, and nothing of the app's is kept.
- **The person is asked as before,** for the folder or the file, with its whole path on the card. The yes holds for that repository by its id.
- **A repository that the app may not see isn't there.** It gets the same answer as for a name that nobody has, so it can't try names out.
- A branch, the mailbox and `..` are refused.

### Where it goes

DESIGN-COMPUTE.md §58.5, as a new §58.5.2, and §31.5.

**What changes there:**

1. A path that begins with `/` meant the root of the app's own repository. It is an evs path now, as everywhere else. No released app had the old meaning.
2. The bridge reached another repository only by its id. It takes its name too.

### Tests

| Test | It holds when |
|---|---|
| **Every form in every call** | each form of a path names the same file in each function that takes one |
| **Only what it was given** ([WASM-4](INTEGRATION.md#wasm-4)) | a path in any form reaches nothing that the person didn't allow |
| **Refusals are errors** ([WASM-9](INTEGRATION.md#wasm-9)) | a conflict, a refusal and a missing file are each their own Go error |
| **A small real app** | one that reads one file and writes another by these paths builds and runs |

### Open

- Go's own `os.Open` knows only the files of the run itself, in memory. Whether it could take these paths is a question of its own (Q-WASM-16).

## 21. How agents and people use a tool that Bot put online (CO-262)

### The owner's words

> CO-262: "how would an agent use the tool? i think we should just standardize a hosted tool having a /openapi.yml for agents to use" (2026-12-29)

> "would the authentication wrapper that allows auth with urnetwork work for api calls also? how does standard auth with urnetwork help make agents calling tools more seamless?" and "there is a .well-known/ standard file thay says how a user can sign in with oauth . Perhaps we just require the user to sign in with urnetwork oauth, or pass along their urnetwork credentials?" (2026-12-29)

> "i feel like our apps should make signing into another tool with urnetwork oauth using the current account seamless" (2026-12-29)

> Asked what other people's agents may do with a shared tool from the start: "Read and change". Whether agents without `ur` get in with the first release: "In the first release". Whether the browser stays signed in on ur.io: "Yes, a ticked box" (2026-12-29 and 30)

**Status.** Decided, for the first release. The first parts are written and not on `sidecar`. The rest is designed.

### Summary

**Each tool has two files.**

| File | What it says |
|---|---|
| `/openapi.yml` | what the tool does and how to call it. Bot writes it with the tool. `/openapi.yaml` and `/openapi.json` answer with the same |
| `/.well-known/oauth-protected-resource` | how to sign in, by the OAuth standard |

**Everybody signs in with URnetwork, and the tool's own address gives a pass.** The pass opens that one tool and nothing else, and is checked on every request. A person's URnetwork credentials never go to a tool, since whoever runs it could keep them.

- **An agent that has `ur` does nothing for it.** `ur` gets the pass and adds it, and the model never sees it.
- **An agent without `ur`** has the tool as an MCP server, made from its `/openapi.yml`. The person adds the address once in Claude Code, Codex, Grok or Antigravity, and signs in once for each.
- **People** open a tool, tap "Continue with the URnetwork app" and say yes once. After that, tools open by themselves in that browser. Tools of the person's own network never ask.

**Other people's agents may read and change from the start.** Whoever shares the tool can turn that down to reading, or off, on the Publish card. Their own agents can always do both.

- `GET` and `HEAD` read, and everything else changes. The tool's file can make a call stricter and never looser, since its maker could write anything there.
- An agent never has more than its person has.
- The tool's page lists each change: who made it, through which agent, and when. A change to a tool that keeps its data with us can be put back.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| The pass for agents | on a branch, not tested |
| The yes for agents, the apps' sign-in, and how Bot writes `/openapi.yml` | designed |
| The MCP address and the list of changes, which ship together | designed |

### Where it goes

DESIGN-COMPUTE.md §25.4 (services that an agent calls) and DESIGN.md's chapters on publishing and on sign-in, by design/source. The full design comes in with the code.

**What changes there:** a tool that asks for a sign-in answers an agent with how to get in, and no longer with a page for people alone.

### Tests

| Test | It holds when |
|---|---|
| **One pass, one tool** | a pass opens the tool that gave it and no other address |
| **No credential leaves** | nothing that a tool receives signs anybody in anywhere else |
| **The method decides** | an agent that may only read can't change anything, whatever the tool's file says |
| **Taken back at once** | a pass ends when the sharing stops, when a person is removed and when agents are turned off |
| **Four harnesses** | Claude Code, Codex, Grok and Antigravity each use a tool by its MCP address |

### Open

- Nothing for the owner.

### Research

- OpenAPI 3.2.1; RFC 8631, 9110, 9512 and 9728; the Model Context Protocol of 2026-07-28. No papers were used.

## 22. The network's language and time zone (CO-265)

### The owner's words

> CO-265: "mail folder names should use the date. also the time should always be in the network's time zone, not utc. people find utc very hard to understand" (2026-12-29)

> CO-295: "also for model selection, we should have a way to set the language in the network along with the time zone. if the language is english, i propose we use bolt. otherwise i propose we use gemma" (2026-12-30)

> On the page "Language and time" in the settings: "Yes, as shown (Recommended)" (2026-12-30)

**Status.** Decided. Written on two branches, the time zone on one and the language on top of it.

### Summary

**A network has one time zone and one language,** for all its devices, agents and enclaves, and for a whole Team.

| | Time zone | Language |
|---|---|---|
| Written as | the name that systems have for it, such as `America/Chicago` | its tag, such as `de` or `pt-BR` |
| At a terminal | `ur timezone`, `ur timezone Europe/Berlin` | `ur language`, `ur language de` |
| What goes by it | every time that a person or a model reads, `date` in `ur bash`, the names in the mailbox | which local model is recommended, and the language in which a ready-made program's agent answers its person |

- **They set themselves.** The device that makes the network gives it its own. An older network gets those of the first device of an Owner or an Admin that finds them missing, and the app says so once. A device that is set to UTC gives neither, since it is most likely a server.
- **They don't travel with the person.** Whoever may change the network's settings changes them, on the page "Language and time" or at a terminal.
- **No server of ours learns them.** They are in the settings that the network's devices encrypt for each other.
- **Where a network has none,** the device's own is used, and the answer says so.
- **What is stored, signed and sent stays in UTC,** and so do the days by which quotas and money are counted. A calendar event keeps its own zone. The apps show times by the device's own clock, and the page says where that differs.
- **A model is told the zone and not the language.** It answers in the language that it is asked in, and to be told of another could change that.

**English recommends Bolt on laptops and desktops, and every other language Gemma** (CO-295). This is switched off until Bolt has done at least as well with the repaired tools (entry 11). A person's own pick always goes first. A changed language downloads nothing by itself.

### Where it stands (2026-12-31)

| Part | State |
|---|---|
| The time zone, in the core, `ur`, the Harness and `ur bash` | on a branch |
| The language, `ur language`, and the recommendation, switched off | on a branch |
| The mailbox's names, and about 25 places of the command line that still print UTC | to be done |
| The page "Language and time" in the apps | designed, and agreed by the owner |

### Where it goes

DESIGN-COMPUTE.md §31.5 (both settings), §6.5 (the recommendation), §33.8 (the note that opens a prompt), §41.9 (ready-made programs) and §61.4 (`date`); DESIGN-UI.md A10.

**What changes there:**

1. CO-253 had every time in UTC. Times are in the network's zone, with its offset: `2026-12-29T09:12:00-06:00`.
2. A time without a zone was refused. It is taken as the network's.
3. §6.5's table of default models gets a row for English before the others.

### Tests

| Test | It holds when |
|---|---|
| **The network's time zone** | a session, a script and an enclave name the same hour for the same moment, whatever computer they run on |
| **The network's language and its model** | English recommends Bolt once it is switched on, every other language Gemma, and nothing is downloaded by a change |
| **One place writes a time** | no other code of ours formats a date or a time. Each exception is listed with its reason |

### Open

- Nothing for the owner.

## 23. The tunnel's helper (CO-258)

### The owner's words

> CO-258: "ok let's go the helper direction. `ur setup` can just preinstall the helper also" and "windows also needs a tun" (2026-12-29)

> Asked whether carrying all internet traffic needs a yes of its own: "No, one yes covers all". Asked whether the first release waits for the helper's review: "Yes, wait for the review", and "we will review in house" (2026-12-29). Of when: "we will do this post merge" (2026-12-30)

**Status.** Decided, as owner decisions [1718](DESIGN.md#od-1718) to [1722](DESIGN.md#od-1722), and on `sidecar` for macOS, Linux and Windows. The review in house is still to come, and the first release waits for it.

### Summary

`ur tun` gives a computer a network interface that leads into its URnetwork network. Only an administrator may make one, and `ur` runs as the person. So a second, small program, `ur-tun-helper`, does those few things and nothing else. The person allows it once, with their password or in Windows' own window. `ur setup` offers it as the last row of its list, so that the question comes while they are setting up anyway.

[TUN.md](TUN.md) is written for the person who reviews it. It has what the helper does, the rules that it is held to, what the code does of each today, and what comes before the review begins.

### Where it is

[DESIGN.md §17.11.1](DESIGN.md#17111-the-tunnel-helper), DESIGN-COMPUTE.md §38.7, §38.8 and §38.12 to §38.16, and the tests TUN-1 to TUN-13 in INTEGRATION.md.

**What changes there:** Appendix F of DESIGN-COMPUTE.md calls CO-258 designed. It is built, and not reviewed.

### Open

- **CO-293** is given out. It is written down here when it is built on all three systems.

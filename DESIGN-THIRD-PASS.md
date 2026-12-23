# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. **None of it governs the current build or the second pass.** Entries follow that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass". IDs continue the same series after DESIGN-MCP.md's: CO-180 follows its CO-179, and DESIGN-COMPUTE.md §52 follows its §51.

## Entries

| # | Entry | Owner statements | Date | Changes |
|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181 | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; the `sidecar-git` skill |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183 | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §12.4, §13.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15 and Appendix K; DESIGN.md §5.9 and §16.7 |

## 1. jj beside git, and one packed store per repo (CO-180)

### The owner's words

> CO-180: "As a third pass, DESIGN-THIRD-PASS.md, I want to evaluate adding ur-jj support as a ur-git alternative that is more efficient in terms of local storage. Evalute how we can support a jj front end to vcs similar to how we support git `https://github.com/jj-vcs/jj`" (2026-12-22)

> CO-181: "`The saving comes from agents sharing one copy of the history, and both tools can do that.` make sure our ur-git also incorporates the savings" (2026-12-22)

**Status.** Drafted 2026-12-22. CO-181 decides that `ur git` gets part A's savings, and so Q-JJ-1. CO-183 (entry 2) decides Q-JJ-2: it lands in the third pass, first. The other questions are open, each with a recommended answer. The ones about storage are Q-JJ-6 to Q-JJ-10.

### Summary

**jj can be supported, but it is not what saves the space.** jj's normal store is a git repository. On this repo's history a jj clone takes 172 MB beside stock git's 165 MB. The saving over `ur git` is real, about 10 times, but it comes from packing, which stock git and jj both do and `ur git` does not.

**`ur git`'s store is the problem.** It keeps every object as its own zlib file, with no deltas and no packs (§13.4). This repo's history takes 1.7 GB that way. By calculation a full clone would not fit §7.5's 1 GiB desktop workspace cap, and each child agent's copy repeats the cost.

**Recommendation, in three parts:**

| Part | What | Why | Recommended |
|---|---|---|---|
| A | **One packed store per repo on each device**, which every `ur git` worktree, and any jj one, borrows from | It is what delivers the storage goal: 165 MB once, where today it would be 1.7 GB for each agent | **Decided for `ur git` (CO-181)**, first |
| B | **Stock `jj` over `ur://`**, supported as stock git is | It already works through a stand-in for `git-remote-ur`. What is missing is identity setup, ref naming, the unmerged-work scan and tests | Yes, second |
| C | **`ur jj`, a bundled front end** for the Harness, in Go, on part A's store | It adds undo, automatic snapshots and conflicts that don't block. It saves no space over part A, and no published measurement shows agents do better with jj | Only if a bench shows a gain |

### What was measured (2026-12-22)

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

### How we support git today, and jj's equivalent

| git today | jj |
|---|---|
| Stock git over `ur://`, through `git-remote-ur` and the local tier (DESIGN §11.11) | Part B: the same path, since jj runs git for its transfers |
| `ur git`, in Go with no process, on every device (§13) | Part C: `ur jj`, on the same store. The real jj can't serve here: IC-7 lets the local Harness start no process, and phones have no git for jj to run |
| The system git in an enclave (§11.5) | Part B: the pinned jj binary beside it |
| The `sidecar-git` skill | Part B: a jj paragraph in it |
| The unmerged-work scan (§36.7) and the names index (§39.5) | Part B: both must learn jj, or they miss work (52.5) |

### To become DESIGN-COMPUTE.md §52

#### 52.1 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-JJ-1 | A repo's history is on a device once, packed, however many agents and front ends use it | CO-180: "more efficient in terms of local storage" |
| R-JJ-2 | A person or agent can use stock jj on an EVS repo under the rules stock git has | CO-180: "similar to how we support git" |
| R-JJ-3 | Sharing a store never lets a run read untrusted content untainted, or read a repo it was not given | I-9, §13.6 |
| R-JJ-4 | No work done in jj is invisible to §36's scan | CO-72 |
| R-JJ-5 | git and jj users share one repo with no conversion | derived |
| R-JJ-6 | Every way `ur git` makes a worktree gets the savings, with no option to set | CO-181: "make sure our ur-git also incorporates the savings" |

#### 52.2 Part A: the device's store

```text
where      one store per repo and device. A repo mounted here already has it: the daemon's bare repository
           (DESIGN §11.11). Otherwise the first ur git clone makes one in the same place and layout, holding only
           the branches asked for, so a later mount adopts it
format     git's packs, version 2, with version 2 indexes, so stock git reads them. New objects start loose
           and are packed at 2,000 loose objects or 64 MiB, whichever is first (both settings)
packing    the system git's gc where there is one. Elsewhere our own writer: today's (evs_git_pack.go) writes
           no deltas, so it gains them from evs_git_delta.go's encoder, trying 10 earlier objects each, to a
           chain of 50, as git does by default, and 4 on a phone. It reads objects as it goes, never the
           whole history in memory. One try is too few: git then packs this repo to 364 MB instead of 165
worktree   keeps its own HEAD, refs, index, state and new objects, and names the store in
           .git/objects/info/alternates, so stock git still opens a full clone
read       the worktree's own objects, then the store, then EVS through the promisor
deferred   the promisor table becomes one sorted file per fetch instead of one file per blob
files      a checkout copies an existing one by clonefile (APFS) or FICLONE (btrfs, XFS with reflink), and
           writes only what differs; elsewhere it writes every file, as today
cap        a workspace's cap counts its own bytes. The store counts once, against the device's cache cap
           where it has one (DESIGN §11.11)
```

**Every `ur git` path shares it** (R-JJ-6):

| Path | Today | With the store |
|---|---|---|
| The Harness's `git clone` | its own loose copy of the history | borrows the store |
| A child agent's worktree (§34.8) | a copy of its parent's, history included | borrows the store and its parent's unpushed objects; files by copy-on-write |
| `ur git clone` by a person or an attached agent | its own loose copy | borrows the store |
| `--sparse`, and any worktree on a phone | loose trees and commits, and a file per deferred blob | borrows the store, which keeps the deferred blobs' table once |
| Agents in an enclave's container | a copy each | one store inside the container, shared by its agents |
| The page Worker (GIT-M13-08, not built) | none | one store in the page's memory, shared by its agents, blobs deferred |
| A worktree made before this lands | loose | its pushed objects move to the store at the next command that writes; unpushed ones stay |

Every worktree's objects open through `newGitObjectStore` (git_objects.go), called from git_repository.go and harness_situation_worktree.go, and it already reads through a promisor. The store becomes a second source there, so the commands themselves should change little.

**Sharing must not weaken the taint.** Today a run is tainted when it fetches an untrusted push. In a shared store another run may have fetched those objects already, so an object's presence says nothing about trust:

```text
fetch      judges the provenance of every push it takes, whether or not its objects are already held, and
           taints before the worktree's refs move (§13.6)
by oid     an object the worktree's own refs do not reach is treated as of unknown provenance: the run is
           tainted before it is shown
scope      one store per repo, never one across repos; opened by the porcelain alone, never by the file tools
other user an agent under its own OS user or in a container (DESIGN §5.5) can't read the device's store. Each
           such user or container has one of its own
```

**Keeping and removing objects:**

```text
roots      each worktree registers its refs and index with the store; gc keeps what they reach and drops the
           registration with the workspace. While any clone borrows the store, gc prunes nothing it can't
           prove unreached from every registered root
erase      an executed drop (DESIGN §11.11) or a redaction (§37) rewrites the packs that hold the object, once,
           instead of in every clone. A jj operation log that still names it is trimmed first
```

#### 52.3 Part B: stock jj

```text
clone      ur mount add <dir> --repo=<id> --jj makes a clone that borrows the store, with jj beside git in it
           (colocated). A plain jj git clone ur://<net>/<repo> also works, as a full packed copy
setup      ur jj setup [<dir>] runs jj config set --repo for user.name and user.email (owner decision 81) and
           for templates.git_push_bookmark = "ur/<sidecar_id>/" ++ change_id.short(). A repo's jj config lives
           outside the repo, and jj ignores git's committer settings, so git-remote-ur can't write it
refusal    the committer refusal prints jj's two commands beside git's
refs       work in progress goes to this sidecar's own refs, where a forced push is allowed. On a shared ref a
           forced push needs an admin (DESIGN §11.8), so jj's amend after a push there is refused
history    EVS keeps every pushed version, so each amend and push stays in the repo's history. The owned
           refs' queue already joins pushes made within 2 s
lfs        jj checks out git-lfs pointers as text. In a repo whose tip requires ur/lfs objects, ur jj setup
           refuses and says to use git
versions   the current jj release and the two before it, retested at each jj release. jj needs git
           2.42 or later, above the local tier's floor of 2.34, so ur jj setup checks it and names the version found
enclave    the image carries a pinned jj, one static binary (30 MB on macOS; 12 MB compressed for Linux)
never      jj pointed straight at the daemon's bare repository (jj git init --git-repo): its writes would
           skip the hooks that hold the committer rule and the journal
```

#### 52.4 Part C: `ur jj`, if the bench supports it

One tool, `jj(args: string[])`, and `ur jj` on the command line, in Go over git_*.go and part A's store.

| Group | Commands |
|---|---|
| Look | `status`, `diff`, `show`, `log`, `evolog`, `file list`, `file show` |
| Change | `describe`, `new`, `commit`, `edit`, `squash`, `abandon`, `restore`, `rebase` (`-r`, `-s`, `-b`, `-d`) |
| Undo | `undo`, `op log`, `op restore` |
| Share | `bookmark`, `git fetch`, `git push`, `ur://` only |
| Parallel | `workspace add`, `list`, `forget` |
| Revisions | `@`, `@-`, `x-`, `x::y`, `x..y`, bookmarks, change ids, `trunk()`, `mine()` |
| Not supported | everything else, answered "not supported by ur jj; supported: …", as §13.5 does |

- **On disk.** Commits are git's, with jj's `change-id` header, so stock jj sees the same change ids. The operation log and workspaces are our own files under `.git/ur/jj/`, never a `.jj` directory, whose format changes between releases.
- **Snapshots.** Taken before each `jj` command, not on each file write. A file the redaction detector flags (§37) is left out and named in the answer.
- **Undo and taint.** Undo never clears a run's taint.
- **One front end per run.** A Harness agent gets `git` or `jj`, set per model by the bench, never both.

**The bench.** §34's parallel-writer tasks and the harness bench's repository tasks, run with `git` and with `jj` on part A's store, for each recommended model. It measures the tasks finished, turns, tokens and work lost. `ur jj` is built only if at least one recommended model finishes more tasks, or the same number for fewer tokens, beyond the bench's noise. Stock jj in an enclave runs it, so nothing of part C is built first.

#### 52.5 Work the scan would miss

A change with no bookmark is on no branch: in the test only `refs/jj/keep/<oid>` held it, and git reported "Not currently on any branch". A jj workspace made without git beside it has no `.git` at all, so §36.7's scan would find no repository there.

```text
find       a .jj directory marks a repository; .jj/repo names the shared one and store/git_target its git
read       the operation log's newest view gives each workspace's change and the visible heads. Read-only, and
           jj is never run
list       every visible change with content that no remote ref holds, by change id and description. Older
           versions of a change are not listed
unknown    a jj format the scan doesn't know is shown as "a jj repository this version can't check", never
           passed over in silence
```

§39.5's index takes tracked paths from git's index file, which a colocated workspace has. One without it is read by `.gitignore` rules, as a folder is.

#### 52.6 Alternatives considered

| Option | For | Against | Verdict |
|---|---|---|---|
| Replace `ur git` with jj to save space | what was asked for | jj's store is git's; packing and sharing save the same with either | rejected |
| Our own jj build with an EVS backend, through jj's `Backend` trait | objects fetched on demand, no local git store | a Rust build for each platform, 30 MB on macOS; the trait changes between releases; the person's own `jj` and jj apps can't open the repo; no phones. Borrowing already takes a clone's history to 2.3 MB | rejected; look again if jj ships its planned daemon |
| Bundle the stock jj binary for the local Harness | complete | starts processes, which IC-7 forbids; needs a system git; no phones | enclaves only |
| Packs in each `ur git` clone, no sharing | simple; no new taint rule | 165 MB for each agent on this repo | the fallback if sharing fails review |
| Shallow clones | small | jj can't deepen one; merges and `log` lose history | rejected |

#### 52.7 Decisions proposed

- **D-JJ-1 (decided for `ur git`, CO-181).** One packed store per repo and device, borrowed by every worktree. *Why:* R-JJ-1, R-JJ-6; it saves the most, and helps git users too.
- **D-JJ-2.** Provenance is judged per worktree, never by an object's presence in the store. *Why:* R-JJ-3; otherwise one run's fetch would launder content for another.
- **D-JJ-3.** Stock jj is supported through `git-remote-ur`, with `ur jj setup` for identity and refs. *Why:* R-JJ-2, for little new code.
- **D-JJ-4.** `ur jj` waits for the bench. *Why:* it saves no space, and its benefit to agents is unmeasured.
- **D-JJ-5.** The scan reads jj's own state and never stays silent about a repo it can't read. *Why:* R-JJ-4.
- **D-JJ-6.** `ur git commit --amend` keeps a commit's extra headers, except signatures, as stock git does. *Why:* R-JJ-5. Today it drops them (git_commit.go:302), so amending a jj user's commit gives it a new change id.

#### 52.8 Questions

**Q-JJ-1.** Is jj the way to save local storage? *Options:* (a) no: fix the store, which helps git and jj alike; (b) yes: move the Harness to jj. *Answer:* (a). *Decider:* owner, decided (CO-181).

**Q-JJ-2.** When does part A land? *Options:* (a) third pass, first; (b) pulled into the second pass. *Answer:* (a). *Decider:* owner, decided 2026-12-22 (CO-183: "Save all changes for the third pass"). Until then a full `ur git` clone of a repo this size doesn't fit the workspace cap.

**Q-JJ-3.** Is stock jj supported officially? *Options:* (a) yes, tested at each release; (b) it may work, untested. *Answer:* (a). People will try it either way, and without 52.5 the scan would miss their work. *Decider:* owner.

**Q-JJ-4.** Is `ur jj` built? *Options:* (a) only if the bench shows a gain; (b) now; (c) never. *Answer:* (a). *Decider:* owner.

**Q-JJ-5.** Does stock jj keep snapshotting untracked files? *Options:* (a) yes for people, whose choice of jj it is, while in an agents' enclave `ur jj setup` sets `snapshot.auto-track` to `none()`, so agents add files by name; (b) off everywhere; (c) on everywhere. *Answer:* (a). *Decider:* owner.

**Q-JJ-6.** Do clones made by stock git borrow the store too? *Options:* (a) yes, those `ur mount add` makes, under the same OS user; (b) no. *Answer:* (a). A plain `git clone ur://…` stays a full copy, since a remote helper can't change how git stores it. *Decider:* peer review.

**Q-JJ-7.** Does `ur git` gain `worktree add`, `list` and `remove`? *Options:* (a) yes; (b) no, since each clone shares the store anyway. *Answer:* (a). Agents reach for `git worktree add` on their own (§36.4), and today it answers "not supported". A new worktree carries its parent's taint mark. *Decider:* owner.

**Q-JJ-8.** How much history does a phone or browser keep? *Options:* (a) commits and trees, with file contents fetched when first read; (b) everything, as a desktop does. *Answer:* (a), with (b) for a repo the person sets to Keep offline. For this repo, stock git's form of (a) is 95 MB with the files checked out, against 165 MB. *Decider:* owner.

**Q-JJ-9.** A desktop holds a mounted repo's history twice: the plain store, and evs's sealed mirror. Is one enough? *Options:* (a) keep both; (b) where this device is not the repo's only holder, drop from the mirror what the store already has, and fetch it again if needed. *Answer:* measure the mirror first, since its size is not known here, then (b) if it is a large share. The mirror's statements and heads always stay, as they prove the history. *Decider:* owner, after the measurement.

**Q-JJ-10.** When does a store leave the device? *Options:* (a) 30 days after its last worktree or mount goes, a setting; (b) at once; (c) never. *Answer:* (a). EVS still has the history, so the cost of a wrong guess is one download. *Decider:* owner.

#### 52.9 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| gc drops an object a borrowing clone needs | medium | a broken clone | registered roots; nothing pruned that isn't proved unreached; JJ-3 |
| The shared store hides a taint | medium | untrusted text acts as trusted | D-JJ-2; JJ-2; a security review before it ships |
| Our packs are wrong | low | lost history | every pack is checked by its index and read back before a loose object goes; stock git's `fsck` in tests; EVS holds the pushed history |
| A jj release breaks setup or the scan | high | jj users stuck, work unlisted | pinned versions, a test at each release, the "can't check" line |
| Agents push many amended versions | medium | EVS storage grows | owned refs' joined pushes; the repo's quota |

#### 52.10 Order

1. **Fix now, on its own:** D-JJ-6, a small change to `ur git`'s amend.
2. **Part A, for `ur git`:** pack reading and borrowing with the taint rule, on every path in 52.2's table; then our delta writer; then copy-on-write checkouts and the single deferred-blob table; then `worktree` (Q-JJ-7). Nothing here waits on jj.
3. **Part B:** `ur jj setup`, the refusal text, the skill and the image, then the scan. It needs part A only for `--jj` clones that borrow.
4. **The bench,** with stock jj in an enclave, then part C or not.

### Changes to the current text

Written against the text as it stands on 2026-12-22. Checked again at the fold, since second-pass entries still to be folded touch §7.5, §13 and §34.8.

1. **DESIGN-COMPUTE §2.4, IC-7.** After "opens no host path outside its workspace", add "but the device's git store, through the bundled git alone (§52.2)".
2. **§7.5, The workspace.** After "counted across the agent's files and `git` worktrees", add "but not the device's shared git store (§52.2)".
3. **§13.4, workspace row.** Replace "packs appear only in transfer" with "history is read from the device's packed store, which the worktree borrows (§52.2)". Its clone row gains "objects the store holds are not fetched again, their pushes' provenance judged all the same".
    §13.2 gains "R-GIT-5: a repo's history is on a device once, packed, whatever number of worktrees use it | CO-181", and §13.12 gains 52.9's first three risks.
4. **§13.5, `commit` row.** After "`--amend` (unpushed commits only)", add "keeping the commit's extra headers, except signatures". If Q-JJ-7 is (a), `worktree` moves from "Not supported" to a row of its own: `add`, `list`, `remove`.
5. **§11.5, The image.** After "the system git", add "a pinned jj".
6. **§15.1.** After the `ur git …` row, add "`ur jj setup [<dir>]`: §52.3", and `--jj` to `ur mount add`.
7. **§34.8, `own` row.** Replace "so the Harness makes the copy, sparse where the parent's clone is, within the child's own workspace cap" with "so the Harness makes the worktree on the device's shared store, its files copied by copy-on-write where the file system can (§52.2)".
8. **§36.7, `scan` row.** After "stashes;", add "a jj repository's changes that no remote ref holds (§52.5);".
9. **§39.5, `covers`.** A jj workspace with no git beside it is indexed as a folder.
10. **DESIGN §11.11.** The `set by` row gains jj's two settings by `ur jj setup`. The gc paragraph gains 52.2's roots rule.
11. **DESIGN §22.9.** A jj row: the current release and the two before it, on Linux, macOS and Windows, through `git-remote-ur`.
12. **skill/sidecar-git.** Add: "If your person uses jj, run `ur jj setup` in the clone once, then use plain jj. Push with `jj git push -c @`."

### Tests

All gate the third pass.

| Test | Priority | It holds when |
|---|---|---|
| **JJ-1. Five agents, one history** | P0 | Five writer agents using `ur git` on a repo with 10,000 commits use at most 1.2 times one packed clone, plus their changed files. Stock git's `fsck` passes in each worktree |
| **JJ-2. A shared store hides no taint** | P0 | Run A fetches an outsider's push and is tainted. Run B fetches the same push, already in the store, and is tainted before its first byte. Run C, naming one of its oids, is tainted before the answer |
| **JJ-3. gc never breaks a borrower** | P0 | A branch a worktree uses is forced over on another device, and gc runs with the clock moved past its prune age. The worktree still reads every object |
| **JJ-4. Erase reaches the one store** | P0 | After an executed drop, no pack, loose object or jj operation the sidecar manages holds the bytes |
| **JJ-5. Stock jj round trip** | P0 | Clone, commit, push, amend, push and fetch with real jj on the real local tier. Another device's `git log` shows the commits and their change ids |
| **JJ-6. The committer rule, in jj** | P1 | A push before setup is refused with jj's two commands. After `ur jj setup` it lands |
| **JJ-7. Shared refs stay protected** | P1 | A non-admin's amended push to `main` is refused, and the same change lands on their own ref |
| **JJ-8. No jj work is missed** | P0 | An unnamed change, in a workspace with git beside it and in one without, is listed as open work. An unknown jj format shows the "can't check" line |
| **JJ-9. git keeps a jj user's change** | P1 | `ur git commit --amend` on a jj commit keeps its change id |
| **JJ-10. Packs without a system git** | P1 | A store packed by our writer passes stock git's `fsck` and is at most 1.5 times git's own packing |
| **JJ-11. Every `ur git` path shares** | P0 | On JJ-1's repo, the Harness's clone, a child agent's worktree, a person's `ur git clone`, a sparse clone, and two agents in one enclave container each add under 5% of the history's packed size to disk |
| **JJ-12. An old worktree gets the savings** | P1 | A loose `ur git` clone with one unpushed commit is opened and committed to. Its pushed objects are then in the store alone, the unpushed commit is intact, and `log` and `status` read as before |

### Research

- **jj's source and docs** at main f53c3858 (2026-12-22), Apache-2.0: `core/src/backend.rs` (the `Backend` trait), `git-backend/src/git_backend.rs`, `lib/src/git_subprocess.rs`, `docs/git-compatibility.md`, `docs/roadmap.md`, `docs/technical/concurrency.md`. https://github.com/jj-vcs/jj
- **Agents on jj.** One web search found opinion pieces and guides, and no head-to-head measurement. One guide argues that git is not automatically the bottleneck, and proposes a measured pilot: https://wavect.io/blog/git-worktrees-vs-jujutsu-ai-coding-agents/ (read as a search excerpt only).
- No papers were used, so nothing is filed in factury.

## 2. The bundled tools under many agents (CO-182)

### The owner's words

> CO-182: "Review all places the bundled ur tools can be more efficient for parallel use by many agents" (2026-12-22)

> CO-183: "Save all changes for the third pass. The third pass will start soon." (2026-12-22)

**Status.** Reviewed and drafted 2026-12-22. No code is changed. The owner decided Q-MANY-1 (every change waits for the third pass), Q-MANY-7 (**200 agents** on one desktop) and Q-MANY-8 (one run may use all 200) the same day. The other questions are open, each with a recommended answer.

### Summary

**The tools are safe to use in parallel, but they don't get faster with it.** Three causes explain most of what was found:

1. **Agents queue for the disk.** Each recorded tool call makes several durable writes, one after another, under locks every agent shares. On the test Mac that allows about 28 tool calls a second in all, however many agents run. One shared log allowed 744 to 2,222 a second with 30 agents, and 3,154 to 7,684 with 200, with the same durability.
2. **Agents repeat each other's work.** Ten agents reading one file, or fetching one repo, download, decrypt and check it ten times.
3. **Limits refuse where they could wait.** A burst past a device limit fails the calls, uses up the run's allowance anyway, and costs each agent another model turn.

§34 and §35 already design the scheduling side: parked calls, keys, jobs, and admission by capacity. This entry covers what the tools themselves cost, which those sections leave as it is.

### What was measured (2026-12-22)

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

### To become DESIGN-COMPUTE.md §53

#### 53.1 Requirements

| ID | Requirement | From |
|---|---|---|
| R-MANY-1 | One desktop runs 200 agents at work, and a tool call's shared waits stay under 100 ms at p95 | CO-182, Q-MANY-7 |
| R-MANY-2 | Identical reads in flight on one device are done once | CO-182 |
| R-MANY-3 | Sharing work never shares trust: each run's policy check, taint, marks and receipts are its own, and come before its first byte | I-9, IC-12 |
| R-MANY-4 | A device limit makes a call wait, within the call's own time, before it refuses. A refused call uses no allowance | CO-182, CO-67 |
| R-MANY-5 | No tool's cost grows with the whole workspace or the whole history when the call touches little of either | CO-182 |
| R-MANY-6 | Nothing becomes less durable: what is synced before a step today is synced before that step after | IC-19, DESIGN §16.7 |

#### 53.2 One log for durable writes (A1, A3, A4, A7)

```text
log       each network has one append-only log in its local state. A writer appends its record, sealed as it is
          today, and waits. One sync covers everything appended before it began, so waiters share it
one call  a tool call's session entry, node state and tool_call entry go in as one append, so they are kept or lost
          together
order     a record chain's entries enter the log in seq order. An entry is signed and appended under the chain's lock,
          and the lock is let go before the sync
files     the files of today are written from the log afterwards, unsynced. A checkpoint syncs them, then cuts the log
restart   the log is replayed over the files up to its last whole record. A torn tail is dropped, as now
before    the model call, the hook's answer or the read that waits for a write today waits for the shared sync, so IC-19
          and §16.7's write-ahead taint hold. An entry is pushed to EVS only after its sync
who uses  record chains, session nodes and state, ingest state, EVS pins and read records, the budget ledger
reads     a read that finds the head where its pin is writes nothing. A record's last-used time is kept in memory and
          written with the next change
erasure   an erase checkpoints and cuts the log first, so no removed bytes stay in it
```

The storage servers already commit in groups (owner decision 140). This is the same idea on the device.

#### 53.3 No agent waits for another's events (A2, A5, A6, A8, A9)

- **Events.** Each run has its own ordered queue to the recorder, and the event path only adds to it. A model call still waits for its own context to be synced (IC-19).
- **Slots.** Built on `sidecar`: parked calls and jobs hold no slot. What remains is the count itself (Q-MANY-8).
- **Runs.** The run store keeps an index by process, so finding a caller's run reads no files.
- **Memory.** Closing a run frees its nodes and its recorder state. Open views share one limit across agents.
- **Rendering.** The path is copied under the lock and rendered outside it. The second render is skipped where nothing was redacted.

#### 53.4 Do it once (B1 to B9)

One helper joins identical work in flight, by key. The first caller does it, the rest wait, and each applies its own checks to the result.

| Work | Key | Rule |
|---|---|---|
| EVS head read | repo, ref, the paths asked | A fresh read never joins another: §32.4 promises it everything pushed before the call, and a read already in flight may have been answered before another device's push. A read that need not be fresh joins only one that began after this device's own last push, so it never misses that push. No head is kept after the read |
| EVS file | repo, ref, path, version | Kept in the device's read cache once verified, and served where the head still names that version. An erased version is never served |
| Listing | repo, ref, path, head | The cached listing is served at the same head, its settings kept with it |
| Push record | repo, push | The opened record is kept. The signer's checks run on every use |
| git history | repo, ref | Entry 1's store holds the objects and the replay state (§52.2). Each worktree still judges every push it takes |
| Search shard tables | shard file, version | Kept in the search cache, which already has a memory limit |
| Token refresh | connection | Once it holds the connection's slot, a call takes the held token if it isn't the one that failed |
| robots.txt | site | Callers already waiting get the same failure. The next fetch asks again |
| Page, within a run | run, URL | As §22.4: nothing crosses runs (Q-MANY-3). The 32 MiB limit governs, not 64 pages |
| Calendar file | link | Kept parsed for its 15 minutes |
| Mail body | message | Parsed once and kept briefly, after the erasure check. Large bodies share one device memory limit |

A caller that gives up doesn't cancel the work while another waits for it.

#### 53.5 The workspace and `ur git` (C1 to C4)

- **Byte count.** The workspace counts once when it opens, then adds and subtracts as its tools write. It counts again after a command that can write behind its back, and once an hour. The names index is kept the same way: `git` tells it which paths it changed, and it doesn't walk the worktree. The cap is checked against the running total.
- **History walks.** `status`, `push` and `merge` stop at the first commits both sides reach, as git's do. The store keeps git's commit-graph file, so the walk opens one file, not one per commit.
- **Checkout.** It uses the index's time, as `status` does, so an unchanged file is not read. Writing and hashing run on several threads, within a device-wide limit.
- **Search in files.** `rg` replaces the walk, with `grep` as its alias (§32). It is registered on `sidecar`. All agents' scans share one device-wide limit on threads and bytes held.

#### 53.6 Waiting and windows (D1 to D5)

- **Check, then count.** A call checks every limit before it takes from any. Past a device limit it waits in arrival order, one agent's calls not ahead of another's, for at most half its own timeout. It is then refused with a time to try again that differs for each caller.
- **Windows kept open.** A connection or calendar link keeps one window while it is in use and for 90 s after, since it already keeps one exit (§25.8). A run's fetches share windows the same way (Q-MANY-2). Searches still use a different exit each where they can (§21.5).
- **Search slots.** A search gives up its slot while it waits for the network.
- **Enclave containers.** Each command's cgroup gets a CPU weight and a memory limit, so one build can't starve the rest. MCP sessions have their own limit, apart from hooks and short commands.
- **`ssh_exec`.** Not built yet. When it is, the daemon keeps one connection per enclave and user, with a channel for each call. Otherwise 50 agents on one device pass §12.4's 16 sessions.

#### 53.7 What 200 agents change

Q-MANY-7's answer is far past the counts the code and the design were set for. On this repo, and on a desktop like the test Mac (10 cores, 64 GB):

| What | At 200 agents, as it is now | Change |
|---|---|---|
| Git history | 340 GB: 1.7 GB of loose objects each | Entry 1's shared store, 165 MB once. **It has to come before the 200-agent target** |
| Checked-out files | 46 GB: 232 MB each | Copy-on-write copies where the file system has them. Elsewhere, such as ext4 and NTFS, agents that only read share one checkout, and disk space limits the writers (§35.15) |
| Agents at work | 32 a run, or half the cores if that is more (8 on `main`) | On a desktop, up to 200 a run (Q-MANY-8) |
| Network windows | 16, and a direct model call holds one for its whole stream | Model calls get their own allotment, apart from the tools' 16. A window's memory is measured first, and the count follows from it |
| Event logs for open views | up to 16 MiB an agent, so 3.1 GiB | One limit of 512 MiB for all agents, the oldest events dropped first |
| Read records | 16,384 a network, so 81 paths an agent. Past that, every read sorts them all, and a dropped record loses its rollback check | 65,536, kept in order of use, so no read sorts |
| A run's shared allowances | 60 fetches, 50 searches, 300 service calls and 200 mail reads, for all its agents | Today's figures for up to 8 agents at work, then an eighth more for each one past 8, counted at the run's highest. At 200 that is 1,500 fetches and 1,250 searches, about $15 of searches, still within the run's budget and the network's daily cap. **A tainted run's limits, such as 50 service reads, don't grow**, since they limit what a hijacked run can take |
| Fetches a device | 5 a second, so 1.5 a minute for each agent | Kept, with waiting (53.6). It is raised only if the bench shows agents waiting on it |

What stays outside the device's control is the model provider's own rate limits. 200 agents on one account may reach them first, and §34.9's failover is the answer there.

#### 53.8 Alternatives considered

| Alternative | Why not |
|---|---|
| Skip or delay the syncs | Fastest, but a power cut could lose what a model or a person already acted on. IC-19 rules it out |
| Keep separate files and only group their syncs | Better than today, but each file still needs its own sync. The log needs one for everything |
| SQLite in WAL mode | It groups little across writers, adds a dependency on every platform, and its pages would need sealing |
| Cache fetched pages across runs | Faster, but one run could learn what another read, and §22.4 says no |
| Raise the limits instead of waiting | It moves the failure to a higher number of agents |

#### 53.9 Decisions proposed

| ID | Decision |
|---|---|
| D-MANY-1 | Durable local writes go through one log per network, with shared syncs and nothing less durable |
| D-MANY-2 | Identical reads in flight are done once, and each run applies its own checks |
| D-MANY-3 | Device limits wait before they refuse, and a refusal uses no allowance |
| D-MANY-4 | The workspace keeps a running byte count |
| D-MANY-5 | `ur git` stops its history walks early, keeps a commit-graph, and trusts file times in a checkout |
| D-MANY-6 | Each run has its own recorder queue, and a closed run's memory is freed |
| D-MANY-7 | One desktop is built and tested for 200 agents at work, and one run may use them all (**decided**, Q-MANY-7, Q-MANY-8) |

#### 53.10 Questions

- **Q-MANY-1. Do the small fixes wait for the third pass?** *Options:* (a) all wait; (b) the token check alone goes in now; (c) all six go in now. *Answer:* (a). *Decider:* owner, decided 2026-12-22 (CO-183). The six are the running byte count (C1), the checkout's index time (C3), the token check (B6), the robots.txt failure (B7), counting only after every limit passes (D2), and freeing closed runs (A8). They go first in the third pass.
- **Q-MANY-2. May fetches share a window?** *Options:* (a) never; (b) within one run; (c) across runs. *Recommended:* (b). The sites one run reads can then be linked by its exit, which its own requests often reveal anyway. (c) would link separate runs.
- **Q-MANY-3. May runs share fetched pages?** *Recommended:* no, as §22.4 says. Only a site's robots.txt is shared.
- **Q-MANY-4. May two identical searches in flight be paid for once?** *Recommended:* no. R-SRCH-8 bars answering a later query, and joining them would test that line to save about $0.012.
- **Q-MANY-5. When does a hook answer?** *Options:* (a) after its entry is synced, as now; (b) once its taint and path holds are synced, the entry following. *Recommended:* (b), except where the Team requires the record, which keeps (a). The shared log makes that wait short.
- **Q-MANY-6. How long may a call wait at a device limit?** *Recommended:* half its own timeout, so 10 s for a fetch. That is long enough to absorb a burst and still leaves time to do the work.
- **Q-MANY-7. How many agents must one desktop carry?** *Options:* 30 (recommended), 50 or 16. *Answer:* **"200"**. *Decider:* owner, decided 2026-12-22. It is the test target, not a cap: CPU, memory and storage still decide how many start (§35.15). Phones keep today's numbers.
- **Q-MANY-8. May one run use all 200?** *Options:* (a) yes: on a desktop the backstop of 32 a run (Q-PAR-9) becomes 200, and a run's shared allowances grow with its agents (53.7); (b) no: 200 is across runs, and each keeps the backstop of 32; (c) yes, once the person approves it for that run. *Answer:* (a). *Decider:* owner, decided 2026-12-22.

#### 53.11 Risks

| Risk | Answer |
|---|---|
| A fault in the log loses several stores at once | Its records carry a checksum and are replayed in order. The crash tests cut the power at every step (MANY-2) |
| A joined read gives a run something it may not see | Policy, taint and marks are applied per caller before its first byte (R-MANY-3, MANY-4) |
| The running byte count drifts | It is recounted after commands that write by themselves, and hourly. The cap may be passed briefly, by at most one command's writes |
| Trusted file times miss an edit | Git's own rule: a file changed at or after the index's time is hashed |
| A runaway run starts 200 agents | Its budget, the depth limit of 4 and admission by capacity (§35.15) still hold it, and Stop ends the whole tree. The person sees the count while it grows |
| Waiting hides a limit that is set too low | Waits go through §34.5's helper, so the run shows them and their cause |

#### 53.12 Order

1. **The small fixes** in Q-MANY-1, and entry 1's shared store, which 200 agents can't do without.
2. **The log** (53.2) and the recorder queues (53.3). They have the largest measured effect, and every other tool benefits.
3. **Joined EVS reads** (53.4), before `rg` over `ur://` is built, since §32 reads a head on every call.
4. **git:** the early stop in history walks, and the shared replay on entry 1's store.
5. **Windows and waiting** (53.6), then the enclave limits before the first enclave runs a Harness.

### Changes to the current text

Written against the text as it stands on 2026-12-22, and checked again at the fold.

1. **DESIGN-COMPUTE §7.5, The workspace.** After the cap, add "counted as the tools write, and again after a command that writes by itself (§53.5)".
2. **§12.4, Limits row.** After "64 an enclave", add "a daemon's calls to one enclave as one user share a session's connection (§53.6)".
3. **§13.4, fetch/pull row.** Add "one fetch of a ref at a time on a device, its result shared (§53.4)".
4. **§22.4, Rates row.** After "5 a second per device", add "a fetch past it waiting its turn first (§53.6)". Its Cache row stays.
5. **§34.8, limits row; §35.15, backstops row; Q-PAR-9; Appendix K's K-33.** The backstop of 32 agents a run, or half the logical cores if more, becomes 200 on a desktop (Q-MANY-8). Phones and enclaves keep it. The limits row also gains "an agent waiting for a person holds no place (§53.3)". The run limits in §21.6 (50 searches), §22.4 (60 fetches), §23.4 (200 mail reads) and §25.8 (300 calls) gain "for up to 8 agents, growing with them (§53.7)".
6. **DESIGN §5.9.** The `net/<network_id>/` tree gains `log/`: "durable writes not yet in their files (DESIGN-COMPUTE §53.2)".
7. **DESIGN §16.7, "How".** After "exits 0 within 300 ms", add Q-MANY-5's answer.
8. **Appendix K, the waits register.** One row, for a call's wait at a limit of its device (53.6). harness_wait_register.go is generated from it:

| ID | Wait | Where | What it holds | What goes on meanwhile | Deadline | At the deadline | Cause | Status |
|---|---|---|---|---|---|---|---|---|
| K-143 | A network call's turn past a limit of its device: a rate of fetches, searches, service calls or calendar calls, or the 16 windows | §53.6 | the call | the run's other work | half the call's own timeout | refused, with a time to try again that differs for each caller; the refused call uses nothing | host | new: D-MANY-3 |

### Tests

All gate the third pass. "Counted" tests count operations, so a busy machine can't fail them.

| Test | Priority | It holds when |
|---|---|---|
| **MANY-1. 200 agents, one log** | P0 | 200 agents each record 20 tool calls at once. Counted syncs are under a tenth of today's, and every entry is present in order |
| **MANY-2. Power cut** | P0 | The power is cut at every step of an append, a sync and a checkpoint. After restart, everything a caller was told is durable is there, and every chain verifies |
| **MANY-3. One slow disk write** | P0 | One run's recorder is held at its write. Every other run's text keeps streaming |
| **MANY-4. Shared read, separate trust** | P0 | A trusted and a refused run ask for one file at once. One download happens. The first is tainted as it would be alone, and the second gets nothing |
| **MANY-5. Your own push is seen** | P0 | A read begun before an agent's push is in flight. The agent's next read returns its push |
| **MANY-6. Ten agents, one file** | P1 | Ten reads at once make one download and one decrypt, counted |
| **MANY-7. A burst past the limit** | P1 | Thirty fetches at once all succeed within their timeouts. Refused ones, with the limit held shut, leave the run's count where it was |
| **MANY-8. One token refresh** | P0 | Ten calls get a 401 for one token. One refresh is made, and the connection stays connected |
| **MANY-9. Writes don't count the workspace** | P1 | With 70,000 files present, 100 edits walk the tree no times. The cap still refuses the edit that passes it |
| **MANY-10. `status` on a long history** | P1 | One commit ahead of its upstream on 10,000 commits, `status` opens fewer than 50 objects |
| **MANY-11. An unchanged checkout reads no files** | P1 | Switching between two branches that differ in one file hashes at most that file and those changed since the index was written |
| **MANY-12. Closed runs are freed** | P1 | After 200 runs open and close, the journal and the recorder hold none of them |
| **MANY-13. 200 agents on one desktop** | P0 | 200 scripted agents of one run, on a stand-in model, each clone one repo of 10,000 commits, then read, edit, search, commit and run `status` for 10 minutes. No call fails for a device limit, shared waits stay under 100 ms at p95, and text keeps streaming in the open view. Run on a machine of its own, since it measures time |
| **MANY-14. A tainted run's limits don't grow** | P0 | A tainted run with 200 agents at work is refused its 51st service read, as a run with one agent is |

### Research

- The code at d0761af59 and the timing programs described above, deleted after they ran.
- No papers were used, so nothing is filed in factury.

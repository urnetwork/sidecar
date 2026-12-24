# Design addendum: changes for the third pass

This file holds design changes that land after [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md)'s entries. **None of it governs the current build or the second pass, with one exception:** entry 3's opening check runs before launch (CO-186). Entries follow that file's rules ("How to read an entry", "Folding an entry in"), with the test gate "third pass". IDs continue the same series after DESIGN-MCP.md's: CO-180 follows its CO-179, and DESIGN-COMPUTE.md §52 follows its §51.

## Entries

| # | Entry | Owner statements | Date | Changes |
|---|---|---|---|---|
| 1 | [jj beside git, and one packed store per repo](#1-jj-beside-git-and-one-packed-store-per-repo-co-180) | CO-180, CO-181 | 2026-12-22 | DESIGN-COMPUTE.md: a new §52, and edits to §2.4, §7.5, §11.5, §13, §15.1, §34.8, §36.7 and §39.5; DESIGN.md §11.11 and §22.9; the `sidecar-git` skill |
| 2 | [The bundled tools under many agents](#2-the-bundled-tools-under-many-agents-co-182) | CO-182, CO-183 | 2026-12-22 | DESIGN-COMPUTE.md: a new §53, and edits to §7.5, §12.4, §13.4, §21.6, §22.4, §23.4, §25.8, §34.8, §34.17, §35.15 and Appendix K; DESIGN.md §5.9 and §16.7 |
| 3 | [Skills: opened, and helping](#3-skills-opened-and-helping-co-184) | CO-184, CO-185, CO-186 | 2026-12-23 | DESIGN-COMPUTE.md: a new §54, and edits to §18, §18.1, §20.9, §31.4, §31.10, §31.14.1 and §41.19; DESIGN.md §16.7; DESIGN-UI.md T51 and T53; INTEGRATION.md's TMPL-15 and HIMP-7. For the implementer: [SKILL-OPENINGS-HANDOFF.md](SKILL-OPENINGS-HANDOFF.md) |
| 4 | [Go apps: built and run on every app](#4-go-apps-built-and-run-on-every-app-co-187) | CO-187 to CO-193 | 2026-12-24 | DESIGN-COMPUTE.md: a new §55, and edits to §2.4, §7.8, §15.1, §15.2, §20.9 and §42.7; DESIGN.md §4, §11.10, §13.7, §16, §18.4, §18.8 and §18.10; DESIGN-UI.md; INTEGRATION.md. For the implementer: [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md) |
| 5 | [ur.io: "Post-AI Privacy", and real screens on the products stack](#5-urio-post-ai-privacy-and-real-screens-on-the-products-stack-ui-112) | UI-112 to UI-115 | 2026-12-24 | DESIGN-UI.md: ur.io's privacy page, the products page's stack, and BR2; INTEGRATION.md. The slices: [ui-products-slices.html](design/mocks/ui-products-slices.html). For the implementer: [SITE-SLICES-HANDOFF.md](SITE-SLICES-HANDOFF.md) |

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
| EVS head read | repo, ref | A caller joins only a read that began after its own last push, so it never sees an older head. §32.4's freshness rule holds: a head is still read for each call |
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

## 4. Go apps: built and run on every app (CO-187)

### The owner's words

> CO-187: "I want to evaluate bundling a go compiler into the default ur toolset (ur-go-build), which can compile to wasm, and a pure go wasm runtime to run wasm programs (ur-run). Does the go core lib make it possible to bundle the build code?" (2026-12-24)

> CO-188: "The use case i'd like to support is to be able to build go programs as wasm and run them on all apps"; then, of a plan that built on phones last, "i wasn tto be able to build on all apps and run on all apps"; and of memory, "the ios app can use a lot of memory. it's only the network extension that is constrained, but we don't need the full sidecar in the network extension" (2026-12-24)

> CO-189: "Please map out the following scenario to the proposal: i want to build an api on my phone that responds to requests using the tls edge, and stores and reads data from my evs. could a wasm program embed sidecar to do this?" (2026-12-24)

> CO-190: "Expanding ` Small ur package that calls sidecar` can we provide a bridge for most sidecar functionality in the running sidecar to the wasm? in this way the wasm program itself would set up the listentls and not require an external coordinator to set it up on its behalf" (2026-12-24)

> CO-191: "`I recommend as itself.` accepted" (2026-12-24), answering "Should a program act as you, or as itself with only the permissions you gave it?"; and "go ahead", answering "Want me to write this up as entry 4 of `DESIGN-THIRD-PASS.md`, with programs acting as themselves and your phone API as the acceptance test?"

> CO-192: Answered five questions one at a time (2026-12-24), each with its recommended option: Q-WASM-2 "Go apps (Recommended)"; Q-WASM-3 "Yes, in the sandbox (Recommended)"; Q-WASM-4 "Not at first (Recommended)"; Q-WASM-5 "Yes, first version (Recommended)"; Q-WASM-6 "Not at first (Recommended)".

> CO-193: "the go app ur bridge needs to include filesystem notify for evs filesystem change events" (2026-12-24)

**Status.** Drafted 2026-12-24, and amended the same day for CO-193 (§55.5.1). No code is changed. CO-188 decides that every app builds and runs, and CO-190 that the app sets itself up through a bridge. CO-191 decides Q-WASM-1, and CO-192 decides Q-WASM-2 to Q-WASM-6. Q-WASM-7 to Q-WASM-11 are technical and open, each with a recommended answer. The implementer's note is [GO-APPS-HANDOFF.md](GO-APPS-HANDOFF.md).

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

**Following a folder** (CO-193), in the same prototype, with a stand-in for EVS:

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
| R-WASM-8 | A Go app can follow a folder of EVS: it is told which files were created, written or removed, while it runs and from where it left off | CO-193 |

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
- **Limits,** all settings: 512 MB of memory, one hour without output or a request before it is asked about, and stopped at once by the person. An app with a watch open isn't asked about: a quiet folder is not an idle app. A Go app that never yields is ended by ending its engine.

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
| **Streams** | `ListenTls`, `Listen`, `Dial`, a model's tokens, `Watch` (55.5.1) | new; each wraps a sidecar call that exists |
| **Go's own `net`** | `http.Get`, `net.Dial`, through the bridge, so modules that use them work | a patch to the library we ship; public addresses go as §22 fetches, a network's own as `Dial` |
| **Never** | keys, secrets and stand-ins' values; approving; members, devices and policy; other Go apps; the daemon's control calls | absent from the package and refused by the host |

##### 55.5.1 Following a folder (CO-193)

`ur.Watch` tells a Go app what changed in an EVS folder, whoever changed it: the person, an agent, a member, or the same app on another device.

```go
w, err := ur.Watch("notes/", ur.Since(last)) // last: the version it had handled, or leave Since out for "from now"
if err != nil {
	log.Fatal(err)
}
for ev := range w.Events { // ev.Path, ev.Op, ev.Version
	switch ev.Op {
	case ur.Created, ur.Written:
		load(ev.Path)
	case ur.Removed:
		forget(ev.Path)
	case ur.Rescan: // too much changed to name: list the folder again
		reload()
	}
}
log.Print(w.Err()) // the permission was withdrawn, or the app is stopping
```

```text
covers      the folder and everything under it, in repos of either mode; a rename is a Removed and a Created
raised      once a change is committed, whether this device or another made it; a file written while offline is
            raised when it reaches the store
names       the host works them out: each signed change says which path tokens it touched and whether it wrote
            or removed them, and this device can already name what it may read; so the servers learn nothing new
merged      changes wait at the host, the newest for each path, until the app takes them; a slow app misses no
            file and holds no queue; past 1,024 waiting paths, one Rescan takes their place
rescan      also sent when a push was too large to list its changes, or the log no longer reaches Since
late        about 2 s after the commit while connected (DESIGN's S2); a lost hint is made up at the next change
            or reconnect, and within the hour at the latest (§11.10)
its own     the app's own writes on this device aren't sent to it, unless it asks with ur.Own, so a handler that
            writes can't set itself off (Q-WASM-10)
permission  reading the folder; Watch asks for it like any first use, and ends with an error once it is withdrawn;
            names written by others carry their taint, as a listing's do (§7.8)
limits      16 watches an app; the host keeps one subscription for each folder, however many apps follow it
bridge      one call, answered when something has changed: no new mechanism, and no work while it waits
```

- **On a phone** events stop when the app is suspended. On return the app gets what changed, merged. No wake push starts a Go app.
- **On ur.io** it works while the page is open: a page can't listen, but it can follow.
- **Two running copies both see each change.** "Keep running on" makes that common. An app that acts on a change, by sending mail say, first writes that it has taken it: the second copy's write is refused, since it was made on an older version (55.8).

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
| D-WASM-11 | The bridge has `Watch` for EVS folders in the first version (**decided**, CO-193). It names files and what happened to them, merges by path, and resumes from a version |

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
- **Q-WASM-10. Is an app told of its own writes?** *Options:* (a) no, unless it asks; (b) yes, marked as its own. *Recommended:* (a). A handler that writes to the folder it follows would otherwise run for ever, each turn a signed push. The same app's writes on another device are always sent.
- **Q-WASM-11. Who remembers where an app left off?** *Options:* (a) the app, by keeping `ev.Version` and passing `Since`; (b) the host, for each file's hash. *Recommended:* (a). Only the app knows when it has finished with a change, and a rebuilt file has a new hash.

#### 55.13 Risks

| Risk | Answer |
|---|---|
| Apple refuses it | Ask first (55.9). The other apps don't depend on the answer |
| A real phone is much slower than the simulator, or ends a web view that uses too much memory | The first step measures an older iPhone and a mid-range Android before anything else is built |
| Go moves its internal packages | The copy follows `cmd/dist`'s list, which Go keeps working for its own build. A release that breaks the script keeps the last toolchain |
| A security fix in Go | The toolchain follows the release's pinned Go, and files built with a version that has a known hole say so, with Rebuild |
| A hostile visitor takes over a Go app | It reaches its own folder and nothing else; outward acts wait for the person (55.6) |
| Two devices write one file | The second write is refused, never merged silently (55.8) |
| Two apps set each other off through a shared folder | Changes merge by path, and each write counts against EVS's own push limits. The record has every write under the app's name (55.6), so the person can see the loop and stop either app |

#### 55.14 Order

1. **Prove it on real phones:** the toolchain and one bridge call in a web view inside our apps, on an older iPhone and a mid-range Android. Ask App Review.
2. **The bridge against a real sidecar on a desktop:** `ListenTls`, EVS with `Watch`, permissions and the record.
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
10. **DESIGN §13.7.** An app listener's connections may be handed to a Go app. **DESIGN §11.10.** Go apps join MCP sessions and `SidecarRepoChangeListener` as receivers of change events, through a layer that names the files (§55.5.1).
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
| **WASM-15. Told what changed** | P0 | A Go app on one device follows a folder that another device writes to. It gets each created, written and removed file by name, in time to serve the new content within 5 s, and nothing from a folder beside it. Stopped and started again with `Since`, it gets what it missed and nothing twice. 10,000 writes at once leave it with every file's last content. It isn't told of its own writes, and a withdrawn permission ends the watch with an error |

### Research

- Go 1.27.5's source: `cmd/dist/buildtool.go` for the copy and its list. Go's release notes for 1.27 mention wasm only for its experimental SIMD packages.
- wazero v1.12.0's README and source. The WASI post on Go's blog (2023-09-13), for `wasip1` having no full sockets.
- Apple's App Review Guidelines, 2.5.2 and 4.7, and Google Play's Device and Network Abuse policy, read 2026-12-24. How they apply to wasm is our reading.
- The code at 54e4cb6b7, and at 8441617e6 for §55.5.1 (`evs_subscribe.go`, `evs_payload.go:352`, `evs_list.go`). No papers were used, so nothing is filed in factury.

## 5. ur.io: "Post-AI Privacy", and real screens on the products stack (UI-112)

### The owner's words

> UI-112: "the mmm/ur.io /privacy page headline should be "Post-AI Privacy"" (2026-12-24)

> UI-113: "the slice images on /products should reflect real product UI on each slice. We need to map each slice to a real product screen, with some exceptions like SDK." (2026-12-24)

> UI-114: "use fable 5.2 max to render the mock up of each slice", then "some slices are already ok like the top two" (2026-12-24)

> UI-115: "on the private models i prefer we should the harness and the bot is active icon with some text streaming on the harness. i'd like that screen to be more alive" (2026-12-24), on seeing the model picker on L4

**Status.** Drafted 2026-12-24. The new slices are drawn in [ui-products-slices.html](design/mocks/ui-products-slices.html). L4 is being redrawn as UI-115 asks, and the mockup shows the model picker there until it is done. No site code is changed. The questions are open, each with a recommended answer. The implementer's note is [SITE-SLICES-HANDOFF.md](SITE-SLICES-HANDOFF.md).

### Summary

1. **ur.io/privacy opens with "Post-AI Privacy".** The policy under it doesn't change, and the page still says it is the privacy policy.
2. **Seven slices of the stack show a real app screen** in place of an abstract drawing. The top three already do, and the SDK stays as it is.
3. **The screens are drawn with the app's own words**, and a check fails when the app changes and the site doesn't.

### What we have today

- **The privacy page** is the legal policy. Its big heading is the document's own title, "Products Privacy Policy", under a badge that says "Legal" (`ur.io/react/src/pages/LegalDoc.jsx` and `ur.io/astro/src/content/Legal.astro`, which also draw the terms and the vulnerability policy). The policy is in English in every language, by design.
- **The stack** has eleven layers. L11, L10 and L9 draw the app. The other eight are plates, and a selected one shows a small abstract picture near its foot, with most of the plate empty. In the site's code it is the `<g class="detail">` of each plate in `ExplodedConnect.jsx`, on `origin/ui-parity/site-products`.

### Part A. The privacy page (UI-112)

| Part of the page | Today | New |
|---|---|---|
| Badge | Legal | **Privacy Policy** |
| Heading | Products Privacy Policy | **Post-AI Privacy** |
| First line of the document | Last modified: … | **Products Privacy Policy**, as the document's own heading, then the date |
| Browser title, address, the footer's link, the policy's text | | no change |

- **Why the badge changes.** Google Play asks that an app's policy be clearly labelled as a privacy policy, for example in its title. "Post-AI Privacy" alone doesn't say so. The badge, the document's heading and the browser title do. The badge's words already exist in all six languages (`footer.privacyPolicy`).
- **Only this document.** The terms and the vulnerability policy keep "Legal" and their own titles.
- **The policy's source doesn't change** (`ur.io/docs/legal/privacy.md`), so no new "Last modified" date is needed. The heading is page copy, not policy.

### Part B. A real screen on each slice (UI-113)

| Slice | The screen on it | What the visitor sees |
|---|---|---|
| L11 Top of stack, L10 Connect drawer | unchanged | the app's own option dialogs and drawer (UI-114) |
| L9 Connect canvas | unchanged | the app's connect screen |
| **L8 TLS edge** | BR2, a device in Bridge | home-server, with its public name and "the key stays on this device" |
| **L7 Mail** | B1, Burner's home | addresses at the person's own name, received by their own indexer |
| **L6 EVS storage** | T46, Which file? | the person's own files, and the device each is on |
| **L5 Private enclaves** | B11, the indexer's status | their mail enclave running, with its provider named |
| **L4 TEE inference models** | T1, Bot mid-run, moving (UI-115) | a private model answering, word by word, "in a TEE", with the Bot icon turning |
| **L3 Connected harnesses** | Attached sessions | work running in Codex and Claude Code on two machines |
| L2 Foundation (the SDK) | unchanged, the exception | |
| **L1 IP routing** | BR1, Bridge by device | the same devices and addresses that slide out around the plate |

**The rules**

1. **A screen that exists.** Each slice is a screen of the app, in a state the app can be in, with the app's own words. The site invents no screen.
2. **One sample network on every slice**, so the slices agree with each other and with the devices around L1: `bitprecipice`, 100.72.0.0/16; this phone .2, laptop .3, desktop .4, home-server .5, and build-box, an enclave, .6.
3. **Few rows, drawn 1.2 times the app's size.** A selected plate is tilted and shown at about two thirds of its size. On a phone's page it is about 270 px wide, where only the larger words can be read, so the callout has to stand without the screen.
4. **A notice the screen shows stays on it.** L5 carries its provider's disclosure as the app words it. A slice may show part of a screen, but never crops one to lose a warning.
5. **Prices come from the live catalog**, none hardcoded (COMPUTE §48.12). A model that leaves the catalog leaves the slice.
6. **The callout beside the plate carries the meaning.** The screen is hidden from screen readers, as the drawing it replaces is.
7. **The plate's front row stays**: its number, name and short note, and the small chips above them.
8. **L4 moves, and only L4.** The answer arrives word by word, rests, and starts again, about every 12 seconds, and the Bot icon turns as DESIGN-ICON.md has it while the bot works. It moves only while it is the selected slice and on screen, with nothing but opacity and transforms changing. With reduced motion it shows the finished answer, still.

**Keeping them true.** The slices are drawn as page markup, like the three app layers, not as pictures of the app. They stay sharp when tilted, translate with the site and follow the live prices. Their words are read at build time from the app's own strings, by name, so a changed string changes the slice, and a removed one fails the build (Q-UI-116).

**The files.** Each screen is one file in [design/mocks/slices](design/mocks/slices), drawn with `kit.css` there. `design/mocks/tools/build_products_slices.py` puts them on the stack.

### Alternatives considered

- **Pictures of the real app on the plates.** They can't go wrong by hand, but they blur when tilted, need one for each language and plate size, and freeze prices.
- **Storage (ST3) for L6.** It is real, but it shows settings: where the store is and how much it holds. It shows no file, and fills under half the plate. It is kept at `design/mocks/slices/alternatives/evs-storage.html`.
- **The model picker (T4) for L4.** It shows a free local model and the sealed models' prices, which the callout talks about, but it is a list. The owner chose the harness at work (UI-115). It is kept at `design/mocks/slices/alternatives/tee-picker.html`.
- **The harness list (T2) for L3.** It doesn't name Codex or Claude Code, which the callout does.
- **Moving the policy to another address** and making /privacy a marketing page. The stores and the apps link to /privacy as the policy.

### Decisions proposed

- **D-UI-S1.** /privacy's heading is "Post-AI Privacy", and the page keeps "Privacy Policy" in its badge, its document heading and its browser title.
- **D-UI-S2.** Each of the seven slices shows the screen in Part B's table, by its eight rules. L11, L10, L9 and L2 don't change.
- **D-UI-S3.** The slices are markup whose words come from the app's strings, never recorded pictures.

### Questions

- **Q-UI-112. Is "Post-AI Privacy" translated?** *Recommended:* yes, in all six languages, as the home page's "Privacy Rebuilt" is. The policy under it stays in English.
- **Q-UI-113. L3's sentence says harnesses "reach every model through ur's gateway", which its screen doesn't show. Change the sentence?** *Options:* (a) "Send work to Codex, Claude Code and other harnesses from any of your devices, and give them every model through ur's gateway."; (b) keep today's. *Recommended:* (a). It says first what the visitor is looking at. *Decider:* owner, since the sentence is site copy.
- **Q-UI-114. L5's screen says its provider "could expose all of it", beside the title "Sealed, and named". Keep the warning on the slice?** *Options:* (a) keep it; (b) show a part of the screen without it. *Recommended:* (a). The app shows it to every person who starts one, and a page about privacy should show no less. *Decider:* owner.
- **Q-UI-115. Which provider does L5 name?** The mockup says Hippius. *Recommended:* one that has qualified on the day the page ships, read from the same list the app reads.
- **Q-UI-116. How do the slices stay equal to the app?** *Recommended:* words from the app's strings at build time, as above, and a person's look at the seven slices when a listed screen changes.
- **Q-UI-117. Whose network is `bitprecipice`?** The mockup prints addresses at it: `sam@`, `admin@` and `family@bitprecipice.ur.network`. *Recommended:* before the page ships, reserve the name for URnetwork, or use one that is. No visitor's mail may reach a stranger.
- **Q-UI-118. L8 says "the key stays on this device" while the phone looks at home-server. Change it?** *Recommended:* yes, in the app too: "the key stays on home-server". Elsewhere "this device" means the one in your hand.

### Changes to the current text

1. **DESIGN-UI.md, ur.io.** A new item, "Privacy page", with Part A's table.
2. **DESIGN-UI.md, "The products page's stack".** The seven decks' pictures become the screens in Part B, by its rules, and `ui-products-slices.html` joins `ui-products-stack.html` as the reference. L3's sentence, if Q-UI-113 is (a).
3. **DESIGN-UI.md, BR2.** The public name's line, if Q-UI-118 is yes.
4. **The core, for T43 and T46.** L6's cards say "Changed 3 hr. ago by Codex on laptop", as DESIGN-UI.md has it. Today the core names no writer for a file on a disk, and sends a device's id for one in a repo. It should send the names before the slice ships.
5. **INTEGRATION.md.** The tests below.

### Tests

| Test | Priority | It holds when |
|---|---|---|
| **SITE-8. The privacy page is still the policy** | P1 | In each of the six languages, /privacy has the heading "Post-AI Privacy" or its translation, once, with "Privacy Policy" in its badge and browser title, and "Products Privacy Policy" heading the document. The policy's text is byte-identical to its source. The terms and the vulnerability policy are unchanged |
| **SITE-9. Real screens on the stack** | P1 | Each of the seven slices, selected, shows its screen with nothing cut off, at 390, 1024 and 1440 px and in Arabic. Every word on it is an app string or sample data. A string removed from the app fails the build, and a price changed in the catalog changes on the slice. L5 shows its provider's disclosure whole. L4 moves only while selected and on screen, and is still with reduced motion |

### Research

- Google Play's User Data policy, read 2026-12-24, on labelling a privacy policy. California's law also asks for a clear link with the word "privacy"; its exact wording was confirmed only from a secondary source.
- The app's screens on `origin/ui-parity/android-next`, whose recorded pictures the slices were drawn from. Burner and Storage have none, so L7 follows the code and [ui-app.html](design/mocks/ui-app.html).
- No papers were used.

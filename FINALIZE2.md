# FINALIZE2: taking over the FINAL-MERGE1 run (handoff of 2026-12-17)

This is the takeover snapshot. Start with [the current execution guide](handoff/fm1/README.md),
[the shared brief](handoff/fm1/BRIEF.md) and [acceptance checks](handoff/fm1/LANES.md).
They replace the scheduling, retry and prompt instructions below. Follow connect/CODESTYLE.md for
implementation and fixes. Use the live board for ownership, dependencies and completion. The snapshot
retains the original task descriptions, owner holds, operating boundaries and recovery evidence.

Times are US Central (CST). ROOT means `/Users/builder/urnetwork-sidecar`. Every path below is on this Mac.

## 0. The short version

- The work is the **FINAL-MERGE1 board**: 475 unique tracks across 82 lane files. The pause count is in section 3.
  `ROOT/.stack/scratch/lanes/fm1/board-progress` prints the live count; `--open` lists what is left.
- Every open track is in section 13, lane by lane, with the work already on its branch.
- Assign ready **lanes** by [role](handoff/fm1/LANES.md#work-ownership-qd-2249). Under QD-2249,
  Sol 6.2 low runs the acceptance loop, merges, tests, initial diagnostics and triage.
  Astra 6.3 xhigh debugs, implements, fixes, authors tests and resolves conflicts. This owner
  direction overrides older instructions, including pinned prompts. Select the profile explicitly
  where supported. Disclose host limitations and delegate to the requested profile.
  Follow the [execution guide](handoff/fm1/README.md#continuous-execution) and
  [QD-2068 reporting](handoff/fm1/README.md#progress-reports).
  Send a concise bar with completed and remaining counts when counts move, a meaningful result arrives
  or a blocker changes. Keep full evidence on disk.
- The lander merges everything queued into one batch, build-checks it once, and lands it on the `sidecar` branches.
- Five **tip shards** test the newest `sidecar` tip in bulk, beside the lanes and the lander. A red shard is fixed
  forward by a small fix track.
- Three **helpers** run all the time: `mem-guard` (memory), `disk-keeper` (disk) and `disk-alarm` (warning). A
  **compile gate** inside `lowgo` limits parallel Go compiles to 3 big and 6 small.
- At the pause nothing was running except the three helpers. Section 4 is your first-day checklist. Section 12 is the
  order to finish the work in.
- **Never** push without the owner's explicit OK to you, merge `sidecar` into `main`, deploy, rebase, read
  `ROOT/vault`, or download anything outside the allowed list. Section 1 has all the rules.

## 1. Hard rules (break none of these)

1. **Branches.** Every repo's canonical branch is `sidecar`. Never merge `sidecar` into `main`. Never push to `main`.
   Never deploy, publish, release or upload anything.
2. **Push only with the owner's OK given to you.** The previous developer's push approvals do not carry over. When the
   owner says yes, use `ROOT/.stack/tools/checkpoint-push` (section 11.4).
3. **Merge, never rebase.** No `git rebase`, no `git cherry-pick` of history that was merged elsewhere, and no
   `git push --force`. Resolve conflicts by keeping both sides' intent.
4. **Never read `ROOT/vault` or `ROOT/.tests.yml`.** They hold secrets. Do not `cat`, `grep`, `ls` or copy them, and do
   not point a tool at them. For every workspace search validate explicit nonempty scoped paths and their
   resolved targets before starting. Stop on empty expansion, broad roots or protected aliases. Never
   fall back to the working directory or follow nested links (QD-2207).
5. **No outside downloads** without the owner's OK. These are allowed:
   - Go modules through `lowgo`'s proxy settings (proxy.golang.org, QD-025), only for modules a `go.mod` names.
   - Advisory reads by the existing govulncheck (QD-1934).
   - The one-off downloads the owner already approved, which already sit on disk (section 2.6). Do not fetch them again.

   Not allowed without asking: npm, pip, Gradle or Maven fetches, Docker pulls, Homebrew, and Git LFS downloads
   (`git lfs pull`, or a checkout without `GIT_LFS_SKIP_SMUDGE=1` in android, config, xops or sidecar).
6. **Keep the ROOT checkouts clean.** `ROOT/<repo>` sits on branch `sidecar`, with no modified or untracked files. Only
   `track-land` moves it. Do all your work in a track (section 5). A dirty ROOT checkout makes every landing refuse
   with exit 3.
7. **Never commit a file over 50 MB.** `sdk/cgo/cgo` is a tracked 44 MB binary: never rebuild it in place (use a temporary output).
8. **Never delete evidence.** That means nothing under `/Volumes/SidecarFast`, `/Volumes/Data`, `ROOT/.stack/scratch`,
   `/Volumes/Extend/urnetwork-sidecar/tmp`, `.../split1-handoff-*`, or the lock and slot files under
   `ROOT/.stack/locks` and `ROOT/.stack/state`. On 2026-12-14 a cleanup helper deleted about 220 GB of evidence: see
   `ROOT/.stack/scratch/lanes/fm1/LOSS-2026-12-14.md`. Section 10 says what you may delete.
9. **Post-quantum everywhere.** No classical-only cryptography. The only two exceptions are the named P-256 ones in
   QD-1888.
10. **Don't touch the toolchain.** Never change a `go` line, the Go toolchain, `lowgo`, the compile gate, or the
    server release lock `server/local/source-graph/lock.yml`.
11. **Never touch the owner's live databases.** Never dial loopback ports 5432, 6432 or 6379-6427. Server tests use
    `ROOT/.stack/server-test.sh`, which talks to the Docker test containers. Never run a whole-suite `test.sh`.
12. **Commits.** Write normal, plain messages, with no AI attribution and no `Co-Authored-By` lines.
13. **Processes.** Stop only the processes you started, by exact pid or task id. Never `pkill go`: the tip shards, the
    lander and other people's work run beside you.
14. **Designer numbering wins.** When a designer's commit reaches `origin/main` and you merge it, their numbering of
    decisions and sections wins over this run's (QD-1879).
15. **Decisions.** Accept the recommended approach for future questions under the owner's instruction of
    2026-12-17. Record it in the ledger and DESIGN-COMPUTE.md or DESIGN-UI.md per section 11. Actual external
    actions and missing evidence retain their separate requirements.
16. **Privacy.** Treat the owner's name, email and accounts as private. Never send them to an outside service.

## 2. The machine and how the work is laid out

### 2.1 The repos

ROOT holds 29 git repositories side by side: android, apple, build, config, connect, extension, factury, glog,
goidenticons, gvisor, linux, localizations, minio, mmm, operator-core, proxy, quic-go, release, sdk, server, sidecar,
skill, sn, tests, userwireguard, version, warp, windows and xops. It also holds `vault` (never read it) and
`warp.json`. Go modules refer to each other through relative `replace` lines, which is why tracks keep the same layout
(next section).

Each repo the run changes has a local branch `sidecar`: that is the product of this run. Four repos have no
`sidecar` branch and stay on `main`, read-only: extension, quic-go, release and version. `origin/main` is the upstream line. The owner
had `origin/main` merged into `sidecar` on 2026-12-16 (QD-1894; section 3.3).

### 2.2 Tracks

A **track** is one unit of work, with a name like `tier-paygo-team`.

- `ROOT/.stack/tools/track-new <track> <repo>...` creates `ROOT/.tracks/<track>/`. That directory holds a git
  worktree on branch `sc/<track>` for each repo you name, plus a symlink to every other repo, so relative `replace`
  lines still resolve. New tracks live on `/Volumes/Extend/urnetwork-sidecar/tracks/<track>`, and `ROOT/.tracks/<track>`
  links there. Older tracks may live in `ROOT/.tracks` itself or on `/Volumes/SidecarWork`.
- Run `track-new` again to add repositories. It validates the track name, requested repositories and physical
  paths before making changes. Peers come only from §2.1 (QD-2220). Never discover siblings by listing ROOT or
  copy an earlier track’s links. An unexpected path or redirected worktree requires inspection of the named
  entry without following its target.
- **Work only inside `ROOT/.tracks/<track>/<repo>`.** Commit there, on `sc/<track>`.
- `ROOT/.stack/tools/track-sync <track>` merges the latest `sidecar` into each of the track's worktrees. If there is a
  conflict it stops with the merge open: resolve, commit, and run it again.
- `ROOT/.stack/tools/track-land --merge <track>` lands the track. Under a lock per repo it merges in anything that
  landed meanwhile, compiles the result, and fast-forwards each `ROOT/<repo>` `sidecar` branch. Inspect the live process and
  log after an interrupted call. Its exit codes are listed here.

  | Exit | Meaning | What to do |
  |---|---|---|
  | 0 | Landed. | Nothing more. |
  | 3 | A ROOT checkout is dirty, or on the wrong branch. | Identify the issue without disturbing another writer (section 4, step 4). |
  | 4 | `sidecar` moved and the merge needs you. | `track-sync`, resolve, retest, then land again. |
  | 5 | Lock busy, or a transient failure. | Run it again. |
  | 6 | The merged result does not compile. | Fix the compile on the track. |

- `python3 -I ROOT/.stack/scratch/lanes/fm1/track-state.py <track>...` shows, per repo: branch, head, commits ahead of
  and behind `sidecar`, uncommitted files, and any merge in progress.
- `ROOT/.stack/scratch/<track>/` is the track's notebook. It can hold `PREP.md` (research done ahead of time),
  `LAND-HANDOFF.md` (what the lander needs), `KNOWN-REDS.md`, `BLOCKED.md` and logs. Read it before touching the track.

### 2.3 Status of a track

Each track's status is a file, `ROOT/.stack/state/fm1/status/<track>.json`. Write it only through:

```
ROOT/.stack/scratch/lanes/fm1/done <track> <status> "<one line>" [repo@commit ...]
```

| Status | Meaning |
|---|---|
| `landed` | The work is on the `sidecar` branches. |
| `verified` | Proven already on `sidecar` (often under another commit id), so nothing to land. |
| `queued` | Committed and quick-checked, waiting in the land queue. |
| `committed-not-landed` | Committed, not landed. The line says why. |
| `waiting` | A prerequisite track has not landed yet. |
| `blocked` | Waits on the owner, an outside service or a real device. |
| `deferred` | Dropped by the owner for now (teep-m12b-provider-adapter, Partner P, QD-1836). |

`landed` and `verified` count as done. `ROOT/.stack/scratch/lanes/fm1/wait-done <track> --minutes N` waits for a
track to become done (exit 0), and exits 3 if it is blocked or committed-not-landed, or 1 if time ran out.

### 2.4 The .stack directory (not in git)

`ROOT/.stack` is the run's private workspace. **It is not a git repository and is not backed up.** Do not delete it,
and do not move it. The important parts:

| Path | What it is |
|---|---|
| `.stack/BRIEF.md` | The run's standing rules. LANES.md overrides it where they differ. |
| `.stack/scratch/lanes/fm1/LANES.md` | **The rulebook for working an item:** kinds of item, the quick check, landing, waiting, evidence, storage, toolchain notes. Read it whole. |
| `.stack/scratch/lanes/fm1/RUNS.md` | The orchestrator's log since 2026-12-14. Append to it as you go. |
| `.stack/scratch/lanes/fm1/lanes/*.json` | The lane files (section 6.1). |
| `.stack/scratch/lanes/fm1/workflows/` | The Workflow scripts: lanes, lander, design fold, main merge, fix runs. |
| `.stack/scratch/lanes/fm1/item.py <track>` | Everything the board knows about a track (add `--full`). |
| `.stack/state/fm1/status/` | Status files (section 2.3). |
| `.stack/state/fm1/landq/` | The land queue (section 7). |
| `.stack/state/fm1/tip-red.md` | The history of tip reds and their fixes. |
| `.stack/questions/` | Question files written by agents (section 11). |
| `.stack/decisions/LEDGER.json`, `RESOLUTIONS.md` | The answered questions (QD numbers). |
| `.stack/tools/` | The run's tools (track-*, lowgo, heavy-slot, compile-gate, mem-guard, disk-keeper, disk-alarm, tip-shard, checkpoint-push). Each has its usage in its header: `sed -n 2,20p <tool>`. Files named `*.before-*` are backups; never run those. |

### 2.5 Go: always through lowgo

Run every Go command as `ROOT/.stack/tools/lowgo <go args>`: `lowgo build ./...`, `lowgo test -count=1 -run X .`,
`lowgo vet ./...`. Never run plain `go`. `lowgo` does four things for you:

- it uses go1.27.5, a toolchain stored at `/Volumes/Extend/urnetwork-sidecar/work/gomodcache` (QD-1800);
- it puts the build cache, the module cache and TMPDIR on `/Volumes/Extend/urnetwork-sidecar/work`;
- it fetches modules only through the allowed proxy;
- it sends every compile through the compile gate (section 9).

If `lowgo` exits 66, report the missing toolchain directory and continue independent work. Preserve the toolchain.

Some tests need special handling. LANES.md's "Toolchain" section has the details:

- **Durable-volume tests** (connect/durablevolume, sn's chain/miner/validator, server's durable blob tests) need an
  internal-disk TMPDIR. Run them with `.stack/scratch/go-toolchain-1-27-5/durable-test.sh`.
- **Server tests against Postgres and Redis**: `ROOT/.stack/server-test.sh <server dir> <go test args>`. Docker's
  `sidecar-test-pg` and `sidecar-test-redis` containers must be up (`docker ps`).
- **sdk/build's make targets** (gomobile, AAR) need
  `GOMODCACHE=/Volumes/Extend/urnetwork-sidecar/work/gomodcache` exported.

### 2.6 Disks

| Volume | Free at the pause | What it holds | Rule |
|---|---|---|---|
| `/` (internal) | ~15 GB | The system, swap, other people's data | Keep off it. When it is low, swap is the cause: load less (section 9). |
| `/Volumes/Extend` | ~4.6 TB | New tracks, lowgo's caches, `tmp/` (scratch and evidence, `$RUN`), approved downloads under `pydeps/` | Your working disk. |
| `/Volumes/Data` | ~466 GB | The owner's external 4 TB disk. It holds the SidecarWork image file and the SidecarFast volume. | Add nothing. |
| `/Volumes/SidecarWork` | ~20 GB | Older tracks (an APFS image on Data) | Don't add tracks here. Leave the tracks that are already there. |
| `/Volumes/SidecarFast` | ~466 GB (shared) | Read-only evidence | Add nothing, delete nothing. |

**After a reboot**, re-attach the SidecarWork image before anything else:

```
diskutil image attach --mountOptions owners --mountOptions nobrowse /Volumes/Data/urnetwork-sidecar/sidecar-work.asif
```

Extend and Data are external drives. If either is missing, report it and suspend work that needs it.

**Downloads already approved and on disk** (use these copies; fetch nothing):

- PyYAML 6.0.4 at `/Volumes/Extend/urnetwork-sidecar/pydeps/pyyaml-6.0.4`, for `connect/api/test_spec.py`.
- The Android privileged-browser list at `.../pydeps/android-privileged-browsers-2026-12-14/apps.json`.
- firebase-messaging in the Android Gradle cache (play flavor).
- The lb image's base layers.
- The chainguard MinIO image.
- config's 1.88 GB of LFS objects (QD-1911; no further LFS downloads).

### 2.7 Git LFS

android, config, xops and sidecar carry LFS files. Run every merge, sync or checkout in those repos with
`GIT_LFS_SKIP_SMUDGE=1` unless every object it needs is already in the repo's `.git/lfs`. In the sidecar repo,
`.git/info/attributes` keeps LFS out (`handoff/split1/*.bundle -filter`): never run `git lfs` there.

## 3. The state at the pause

### 3.1 The board

At the pause (2026-12-17 12:20): **318 of 475 tracks done** (223 landed, 95 verified). **157 remain**: 124 not
started, 32 started (`waiting`; most have commits on their branch), and 1 deferred.

`board-progress` counts each track once, by its status file. "Done" means landed or verified. The one deferred track
is teep-m12b-provider-adapter (Partner P, QD-1836): leave it unless the owner revives it.

The original FINAL-MERGE1 board of 260 tracks is all done but five. The other 215 tracks came later:

- the designer's changes of 2026-12-16 (lanes 43-46);
- the Burner and Bot beta (lanes 53-56);
- the amendments audit of 2026-12-17 (lanes 57-82).

### 3.2 What runs now

At the pause, after section 3.9's landings, **no Workflow run, lane, lander, shard or fix run was running.** Every
track in section 13 is waiting for you. The hourly heartbeat cron of the old session was deleted.

Still running, and meant to keep running (they guard the disks and memory for you):

| Helper | pid at the pause | Command |
|---|---|---|
| mem-guard | 6176 | `MEMGUARD_MAX_BIG=3 MEMGUARD_MAX_RUNNING=9 ROOT/.stack/tools/mem-guard` |
| disk-alarm | 6179 | `ROOT/.stack/tools/disk-alarm 3 20 200` |
| disk-keeper | 6213 | `ROOT/.stack/tools/disk-keeper` |

The Docker containers `sidecar-test-pg` and `sidecar-test-redis` (the server test stack) are up. So are
`urnetwork-local-pg` and `urnetwork-local-redis`: those are not yours, so leave them alone.

For historical recovery only, the previous Claude Code session was `0e1c4811-5acb-4f27-afef-296dd2444dae`. Others appear in
`lane_journal.py`, `SESSIONS`. Their run journals are under
`~/.claude/projects/-Users-builder-urnetwork-sidecar-sidecar/<session>/subagents/workflows/`.

### 3.3 The main merge (QD-1894)

On 2026-12-16 the owner asked to merge every repo's `origin/main` into `sidecar` (never the reverse), then push. One
track per repo group, conflicts resolved keeping both sides. A test that only fails because of main's own code is
listed in the track's `ROOT/.stack/scratch/<track>/KNOWN-REDS.md`, and lanes don't fix it (QD-1486).

| Track | Repos | State |
|---|---|---|
| main-merge-sidecar-1216 | sidecar | landed |
| main-merge-core-1216 | connect, sdk, proxy, goidenticons (with sidecar's follow-ups) | landed: connect a1e97f90, sdk 0b2b8490, proxy fd4e38a, goidenticons 6df985d, sidecar 73a87e1be |
| main-merge-mmm-1216 | mmm | landed |
| main-merge-desktop-1216 | linux, windows | landed: linux 1761667a, windows 658d518c |
| main-merge-ops-1216 | build, config, tests, skill, xops, warp | landed: build 5e64d00, config 32429af, skill 820a0f5, tests dcc065e, warp f4a43d0, xops 5cb5d30 |
| **main-merge-server-1216** | sn, server, sidecar | **not landed.** Merged on the track (server +1691 commits, sn +214, sidecar +3). At 07:22 server and sidecar built and vetted in both profiles, but **sn did not build** (`logs/checks-summary.txt`). The agent fixing sn was stopped at the pause. Notes and scripts: `ROOT/.stack/scratch/main-merge-server-1216/` (`checks.sh`, `checks2.sh`, `remaining.txt`, `logs/`). |
| **main-merge-android-1216** | android, localizations | **not landed.** Merged and theme-fixed on the track (android +377 commits, localizations +197). Root tests pass 53 of 55; the 2 known reds are in `KNOWN-REDS.md`. Core has landed, so the merged-sdk AAR could be built: at the pause the land run had built the AAR, and **Gradle leg 1 failed (exit 1)**. Its evidence is in `/Volumes/Extend/urnetwork-sidecar/tmp/main-merge-android-1216.fd8AVsYa/gradle/leg1/`. Leg 2 was running. The agent's unfinished test edit is saved as WIP android 22ac5d093 (`RouteLookupTest.kt`). Steps to land are in `ROOT/.stack/scratch/main-merge-android-1216/BLOCKED.md`, "To land". QD-1717's two known Gradle failures are not this track's. |

Core's KNOWN-REDS (`ROOT/.stack/scratch/main-merge-core-1216/KNOWN-REDS.md`):

1. sdk's js/wasm test leg doesn't compile (`snFleetDeviceWork`).
2. `check_openapi`: the js generator can't run on the sidecar spec.
3. The credential cases: fixed.
4. `TestApiAdminRoutesMatchTheServer`: waits for the server merge.
5. AppleSize reads GOROOT under `-trimpath`.

`tip-reds-sdk-tail-0710` was fixing 1, 2 and 5 (section 3.4).

Other main-merge facts:

- Connect's wire numbers moved for main: `Ack.nothing_delivered` is 19, and `CreateContract.window_delegation` is 11.
  The design text still says 18 until the fold (QD-1928).
- The ROOT checkouts of factury, apple and windows were switched from `main` to `sidecar` on 2026-12-17, because a
  ROOT checkout on `main` makes landings refuse.

**Push.** The owner's 2026-12-16 "pull and push" covered pushing after this merge. It was waiting for the server and
android merges to land, and nothing has been pushed since the merge. That approval was given to the previous
developer: **ask the owner again before you push** (section 11.4).

### 3.4 Tip reds open at the pause

Last results (`ROOT/.stack/scratch/lanes/fm1/tip-red`; logs in `ROOT/.stack/scratch/tip-shards/<shard>/<sha>.log`):

- **root-plain**, red at sidecar 2d6d7fc6f (24 failures):
  - TestAdminFilingsInUrDaemonsShapeReplaceTheCarriedRecords
  - TestAFollowersConfigWriterDrawsTheBlockItsNetworkLacks
  - TestAMemberRemovalInUrDaemonsShapeReSignsTheBlockAtOnce
  - TestARevocationInUrDaemonsShapeReSignsTheBlockAtOnce
  - TestCloudRevokeSurvivesReconcileIdentityRefresh
  - TestCommunityStorePublicFollowerRefusesPrunedAnchorAndColdProjection
  - TestCommunityStorePublicFollowerSelectsAndStopsUsingCompromisedHolder
  - TestConfigFollowerAclEvaluatesLocalPolicy
  - TestConfigFollowerIsOneASidecar
  - TestConfigFollowerOfAJoiningDeviceStandsOnceItsFullRereadAgrees
  - TestConfigFollowerRefusalLeavesOtherNetworksFollowing
  - TestConfigFollowersKeepEachNetworksLogInItsOwnStore
  - TestConfigFollowerStandsOnlyOnTheAnchoredHead
  - TestEvsBoundedBodyTransfer
  - TestFs97* (five; sidecartest/fault, fixed after this run by tip-reds-fs97-0450 at 9f02e2171)
  - TestHostedSocketsFollowVerifiedKeyRotation
  - TestStandingConfigFollowerInstallsForwardingOnFirstOpenAndRestart
  - TestSupportSentBundleAcceptsEquivalentIdentityDuringRead
  - TestTlsPublishRulesOnAConfigWriterInUrDaemonsShape
  - TestTlsPublishRulesOnAMembersDeviceInUrDaemonsShape
- **root-hooks**, red at c84233bab: the same set, plus:
  - TestBridgeContractFieldsAreConnect1
  - TestFs129OfflineWithNoNetworkListener
  - TestFs97ARepostRunLateLeavesTheActToItsRetry
  - TestP2pPairMovesAndBackUnderALiveRpcAndStream
  - TestTlsPublishRulesRefuseASaveWhoseNetworkMovedWhileItPlanned
- **modules**, red at 9f02e2171: sidecartest's TestBridgeContractFieldsAreConnect1 and
  TestStreamCarriesBytesAcrossANewEpochOfItsSession.
- **rules**, red at 46dbc38be: check's TestMetadataListIsSection2sBlock, TestDeps and TestX9.
- **companions**, red at 0702a3cdb. Most of those reds were fixed afterwards (sdk 9b4af940 and bf131c0f). What stays
  red is the sdk tail below, and TestApiAdminRoutesMatchTheServer, which waits for the server merge. Restart this
  shard only after main-merge-server-1216 lands.

**Likely causes.** Two changes landed shortly before:

- `storage-limits-every-host` (574fd81cc, QD-1887) put the storage limits on every host. A test world that leaves
  its network on the fake quota's default Community tier now sees its log as an island it cannot open, so its acts
  stay pending with "storage store unreachable". tip-reds-fs97-0450 and tip-reds-cli-member-search-2335 fixed two
  such worlds by giving the network Pro, as `NewFs98World` does.
- main-merge-core-1216 changed connect: wire renumbering, retired fields, and the PQ identity epoch.

The fix tracks, each split by cause, are written up in `workflows/tip-fix-1200.js`. The tracks exist at sidecar
9f02e2171 with no work yet, except `tip-reds-check-rules-1200`, which has a WIP commit:

| Track | What it fixes |
|---|---|
| `tip-reds-root-tier-1200` | The storage, follower and tier-shaped root reds. |
| `tip-reds-root-identity-1200` | The identity and connect-shaped root reds. |
| `tip-reds-check-rules-1200` | The rules shard. |
| `tip-reds-sidecartest-1200` | The modules shard. |

Two smaller fix tracks were cut short too:

- `ios-leg-program-team-seam` (QD-1932) adds `program_team.go` to `iosExtensionLegSeams` so the iOS extension leg
  reaches its closure again. Committed on the track (sidecar d1c46e286, +3). It changes `check/`, so it needs check's full rules (landcheck through heavy-slot, about 2 hours); that run was stopped at the pause. Next: `track-sync`, the rules run, then land.
- `tip-reds-sdk-tail-0710`: sdk/build's TestMobileSidecarHandleListIsTheSdks (SidecarOtherDeviceInventory, Reader
  and Review missing from `mobileSidecarHandleTypes`), and core KNOWN-REDS 1, 2 and 5. Work in progress, saved as WIP sdk ad24505e and connect b353f799: the AppleSize test, the mobileexports handle list, the js OpenAPI generator, and the regenerated `client.ts` and `openapi.ts`, plus 4 lines in `connect/api/bringyour.yml`. Read it, finish it, and run connect's OpenAPI suite (LANES.md) before landing.

The history of every red and its fix is in `ROOT/.stack/state/fm1/tip-red.md`.

### 3.5 Work saved as WIP at the pause

The stopped agents' uncommitted changes were committed on their own track branches, so nothing was lost. None of these
is qualified: read the change, then finish or redo it.

| Track | Repo | WIP commit | What it holds |
|---|---|---|---|
| fold-28-open-reviews | sidecar | 4b879702e | 5 lines of DESIGN-SECOND-PASS.md |
| himp-drop-pig | build | c6e7b03 | enclave test, cloud README, enclave/build.sh |
| plan-m12-05 | sidecar | bd3a2e5c1 | plan sign-in (plan_signin*.go, plan_end.go, about 1,900 new lines) and settings |
| tip-reds-check-rules-1200 | sidecar | 31a789d1f | 14 lines in check/metadata_list_test.go (an agent 3 minutes in; check it) |
| tip-reds-sdk-tail-0710 | sdk, connect | ad24505e, b353f799 | see section 3.4 |
| main-merge-android-1216 | android | 22ac5d093 | a RouteLookupTest.kt fix for the Gradle run |
| design-fold-c1 | sidecar | 4884eb88a | the next second-pass entry (20 or later), part-folded into DESIGN*.md and INTEGRATION.md, with test fixture changes |

The 32 `waiting` tracks in section 13 have committed work from earlier sittings, too: section 13 shows how much.

### 3.6 The design fold (QD-1838)

The owner chose to fold all of DESIGN-SECOND-PASS.md (now 30 entries) and the missed pre-freeze changes into
DESIGN.md, DESIGN-COMPUTE.md, DESIGN-UI.md and INTEGRATION.md, entry by entry. Each entry lands as its own commit, and
its body in DESIGN-SECOND-PASS.md becomes one line naming that commit.

- **Entries 1-19 are folded.**
- **Entries 20-27, then "the missed changes", are not**: they are long (thousands of lines each). The fold run was stopped while chain c1 worked on the next entry; that work is WIP 4884eb88a on `design-fold-c1`.
- Entries 28-30 belong to lane 57.
- The run's script is `workflows/design-second-pass-fold.js`; its tracks are `design-fold-c<N>`.
- When it is all folded, record `design-second-pass-fold-run` landed (section 12, step 4).

### 3.7 The land queue

Empty: nothing queued or claimed. `failed/` holds only two old `.reason` files, for tracks that landed later (tier-products-page, beta-factury-support-release). `failed/` is empty. Land batches 1-42 exist; each has a `BATCH.md` in `ROOT/.stack/scratch/land-batch-N/`.

### 3.8 Questions

Every question file through QD-1933 is recorded. The owner items still open are in section 11.2.

### 3.9 Landed during the pause itself (2026-12-17, 11:56-12:30)

The owner asked to land here anything that could land within 30 minutes. That landed:

- `main-merge-ops-1216`: the follow-up build 5e64d00, which puts six submodule pins back, by fast-forwarding
  ROOT/build. This was BLOCKED.md's recommended option 1, the landing track-land would have made: ROOT/build's
  submodule drift was the only thing stopping it. ROOT/build is now clean.
- `land-batch-41` (sidecar 9b9d37e7d): cli-update-verify-switch and tier-credit-expiry.
- `land-batch-42` (sidecar 5321aac2a): plan-m12-03 (PLAN-M12-03 and PLAN-M12-04).

The rest could not land within 30 minutes, so it is handed to you:

- the iOS seam's 2-hour rules run;
- the sdk tail, still being written;
- android, whose Gradle leg 1 failed;
- the server merge, where sn does not build;
- design entries 20-27, each thousands of lines;
- the four tip-red fix tracks, which need the root package's 2-4 hour tests;
- all lane work.

Every stopped run's uncommitted work is saved as WIP (section 3.5). The `sidecar` tips at the pause: sidecar
5321aac2a, build 5e64d00. Check the others with `git -C ROOT/<repo> rev-parse sidecar`.

## 4. First day: checklist

The coordinator checks the live system from `ROOT/sidecar`. Reuse active helpers and workers.

1. **Disks.** Run `df -h / /Volumes/Extend /Volumes/Data /Volumes/SidecarWork /Volumes/SidecarFast`. All five must be
   there; re-attach SidecarWork if it is missing (section 2.6).
2. **Helpers.** Run `pgrep -fl 'tools/(mem-guard|disk-keeper|disk-alarm)'`. You should see three processes. If any is
   missing, check its log and restore that helper in the background.

   ```
   MEMGUARD_MAX_BIG=3 MEMGUARD_MAX_RUNNING=9 ROOT/.stack/tools/mem-guard
   ROOT/.stack/tools/disk-keeper
   ROOT/.stack/tools/disk-alarm 3 20 200
   ```

   `disk-alarm` exits when a disk runs low (internal under 3 GB, Data under 20 GB, Extend under 200 GB). When it
   exits, free space (section 10) and start it again. If `disk-keeper` exits, it printed why: read it, fix it, and
   start it again. Never start a second copy of any helper.
3. **Docker test databases.** Confirm `docker ps` shows `sidecar-test-pg` and `sidecar-test-redis`.
   If absent, report the missing prerequisites and continue independent checks.
4. **ROOT checkouts.** Check each named repo in section 2.1 with `git -C ROOT/<repo> status --short --branch`.
   Expect clean checkouts on `sidecar`, except the four read-only main repos above. Identify any other writer
   through RUNS.md. Leave unrelated files and branch selections intact.
5. **Progress.** Read the initial counts with `ROOT/.stack/scratch/lanes/fm1/board-progress --bar`.
6. **Tip state.** Run `ROOT/.stack/scratch/lanes/fm1/tip-red`. Section 3.4 lists the reds open at the pause.
7. **Questions.** Run `ROOT/.stack/scratch/lanes/fm1/unrecorded-questions` and record what it lists (section 11).
8. **Log.** Append a dated status and recovery record to RUNS.md.
9. Then follow section 12.

## 5. Working one track by hand

The [lane guide](handoff/fm1/LANES.md) defines acceptance and delivery. Use the same procedure for
manual and automated work.

1. **Status first.** Check the live status, land queue and active workers. Reconcile existing delivery evidence.
   Skip a handled or held member and continue with the other members in its group.
2. **Read** `python3 -I ROOT/.stack/scratch/lanes/fm1/item.py <track>`, the lane file's note for the item,
   `ROOT/.stack/scratch/<track>/` (PREP.md first), and the design sections it names.
3. **Don't repeat work.** Look for existing branches:
   - `git -C ROOT/<repo> branch -a --list "*<track>*"`;
   - `git -C ROOT/<repo> log sidecar --grep "<task id>"`;
   - `ROOT/.stack/scratch/lanes/fm1/branch-audit/AUDIT.md`.

   If a branch holds the work, merge it into the track. If `sidecar` already holds it, record `verified`.
4. **Open the track:** `ROOT/.stack/tools/track-new <track> <repos>`, then `ROOT/.stack/tools/track-sync <track>`. If
   it already has commits (section 13 shows them), read `git log --oneline sidecar..HEAD` in each repo first, and carry
   on from them.
5. **Build** what the plan and brief ask, at the quality bar BRIEF.md sets: fail closed, nothing faked.
6. **Check the result.** Follow the [acceptance checks](handoff/fm1/LANES.md#acceptance-checks).
   Sol confirms actual execution and hands failures to Astra. Astra repairs the cause and supplies
   corrected pins to Sol for retesting. Preserve the results and recheck adjacent behavior.
7. **Deliver.** Follow the [handoff procedure](handoff/fm1/LANES.md#delivery-and-verification) and section 7.
   Continue with other ready items as soon as the handoff is recorded. Track any unsatisfied prerequisite or
   external hold by name. Revisit it when the necessary work lands or new evidence arrives.

## 6. Running the lanes in parallel

### 6.1 Lane files

A lane file is `ROOT/.stack/scratch/lanes/fm1/lanes/<id>.json`:
`{"id", "name", "scope", "items": [{"track", "kind", "note", "waitFor", "tracks"?, "brief"?}]}`.

- `note` is the orchestrator's instruction to the agent. You may edit notes at any time: the agent reads them live.
- Keep all delivery prerequisites in `waitFor`. Start implementation and focused tests now when a published
  interface or a pinned private projection suffices. See the [QD-2121 workflow](handoff/fm1/README.md#implementation-before-delivery)
  for the optional `implementationWaitFor` subset and the separate source evidence report.
- Some items cover several tracks (`tracks`). An item whose note begins "Moved to lane N" is owned by lane N: the
  older lane only verifies it later.
- Before editing a lane file, copy the whole `lanes/` directory to `lanes.before-<date>-<reason>/`, as the earlier
  backups show.
- Don't reorder or remove items of a lane that is running.

### 6.2 Launch and resume

Use the [execution guide](handoff/fm1/README.md#continuous-execution). Give each lane its current objectives,
acceptance checks and evidence paths. Scope, domain and note fields retain the task requirements. Old account,
restart, model and session directions are historical. Check live workers before assigning a lane.
Refresh the board after each handoff and before resuming interrupted writes.

### 6.3 Capacity and recovery

Follow §9 for parallel checks and resource safeguards. Keep one writer per track and one lander.
Prefer ready work that releases other tracks. A handoff keeps the same
track, queue position, original evidence and reservations. Continue checks alongside independent work. Reconcile a lost result with
the job's live state, logs, commit ancestry and receipts. Fix verified gaps and rerun affected checks.

### 6.4 Which lanes to launch

Run `ROOT/.stack/scratch/lanes/fm1/board-progress --codex` for candidate assignments with ready members.
Confirm each member's brief, prerequisites and ownership before acting. Use `--ready` for a human-readable list.
Queued, claimed and held work stays in the remaining count. Moved members appear under their receiving lane.

What the lane groups are:

| Lanes | What they build |
|---|---|
| 20, 25, 33 | The last split-pending tracks: signature tickets and FS-150, and mail's remote send and paired wake. They wait on each other. |
| 41 | Harness skill-read defaults. |
| 43-46 | The designer's 2026-12-16 changes: compute tiers, credits, Pay-as-you-go Team, cache affinity, the independent reviewer. Lane 44 holds the store items (owner items 22-23). |
| 53-56 | The Burner and Bot beta, built dark: server schema, routes, gates and admit job; clients; ur.io pages; the TestFlight and Play testing builds; the parity check. |
| 57-61 | Design folds from the 2026-12-17 amendments audit: entries 28-30, the wire, storage and net, compute, and the UI mocks. They wait on the design fold run (section 3.6). |
| 62-82 | The rest of the second pass: `ur update` and the console, Burner mail records, TEE direct payments, ur.io and CLI launch pages, the web app, plans, storage and net tail, the support service, install and disclosures, parallel work and deadlines, open threads, redaction, files and `open`, harness strength, the picker and amplifiers, attached sessions, the reviewer and TEE cache, templates and import, enclaves, Android Bot screens, desktop menus. |

The scope and source of each lane are in `ROOT/.stack/scratch/amendments-audit-1217/AUDIT.md` (lanes 57-82) and
`ROOT/.stack/scratch/beta-1216/` (lanes 53-56). Each item's note says where its brief or plan is.

### 6.5 Existing local workers

Assign a lane by ID. Use `board-progress --lane <id>` to refresh remaining items. Read live notes and
apply section 5 to each ready member. Continue with the next member while the batch lander integrates handoffs.

## 7. Landing: the lander and the land queue

**Lanes don't land.** They queue (section 5, step 7). One lander lands everything queued, in batches (owner
2026-12-15, QD-1850: "land all changes at once and do testing in bulk").

The queue lives in `ROOT/.stack/state/fm1/landq/`:

| Path | Meaning |
|---|---|
| `<track>.json` | Queued. |
| `claimed/<track>.json` | Taken by a batch now. |
| `done/` | Landed. |
| `failed/<track>.json` and `<track>.reason` | Dropped twice and pending diagnosis and repair. |
| `BATCH-MODE` | A marker file that keeps the batch mode on. Leave it. |

QD-2204 and QD-2205 apply to all current and incoming prepared queue entries. Follow
[local landing and acceptance](handoff/fm1/LANES.md#local-landing-and-acceptance-qd-2204-and-qd-2205).
Merge locally in FIFO order as soon as safe and verify exact inputs in parallel. Preserve every obligation
for acceptance. Only actual ancestry advances source dependencies. Keep explicit acceptance holds open.
Use `board-progress --codex --role lander` for the sole lander. Follow
[delivery and verification](handoff/fm1/LANES.md#delivery-and-verification).
During a long full check, the sole lander can use [ordered batches under QD-1999](handoff/fm1/ORDERED-BATCHES.md).
That path journals each batch separately and permits delivery only after all earlier batches reconcile.
For the regular queue, follow these steps.

1. Check for a surviving lander. Resume existing claims first using their BATCH.md files, worktrees, logs,
   live jobs, receipts and receiving branches. For a new claim verify the [QD-2167 boundaries](handoff/fm1/LANES.md#provisional-ordinary-handoffs-qd-2167).
   Choose a complete eligible FIFO prefix of N members, at most 30. Run `landq-batch-claim --max N --minutes 0 --json`
   with that count. Compare the returned members and order to the review before merging. Reconcile any discrepancy.
   Use [QD-2250](handoff/fm1/README.md#recover-a-batch-qd-2250) after a lost reply. The next number is for
   an unassigned group. A partial delivery keeps its original batch name and ordered membership.
2. Create `land-batch-N` with the union of required repos. Merge each member in queue order with
   `--no-ff` and rerere enabled. Regenerate shared outputs including bindings, protocol and license catalogs.
3. Check changed integration paths on the frozen inputs early. Follow the [repair cycle](handoff/fm1/LANES.md#repair-cycle-qd-2201)
   and [pending-check procedure](handoff/fm1/LANES.md#superseded-pending-checks-qd-2202).
   Apply QD-1959 and [shared checks under QD-1993 and QD-2257](handoff/fm1/LANES.md#shared-full-landcheck-qd-1993)
   to the integrated candidate. Never land an incomplete member.
   For an unsafe member stop in order. Preserve recoverable preimages and the pending verification record.
   Correct failures and rerun affected checks in parallel with continued local integration. Record the final candidate, per-member results, conflicts and corrections in BATCH.md.
4. Land with `track-land --merge`. Verify ancestry in each repository. Record each landed member with its
   revisions, apply its task-draft lines once and move its claim to done/. Reconcile interrupted steps from actual
   evidence. Recheck `board-progress --verify <track>` before moving on.
5. Keep claiming while eligible work remains. Report board counts and verification pending separately. A quiet queue alone does not end the run.

**Recovery.** Preserve the original membership and failed evidence. Requeue a dropped member once. On a second
drop, preserve the receipt and reason in failed/ and record committed-not-landed. Assign the repair on its
track. Diagnose, sync, correct and retest. Preserve the failed files in scratch and submit a fresh handoff
through the normal queue. Keep other batches moving. A lost audit calls for another read of the same
candidate. Repeating a write requires evidence of a specific gap.

## 8. Tip checks: testing in bulk, beside the landing

Alongside local integration and verification, five **tip shards** continuously test the newest `sidecar` tip
in bulk (QD-1830), each in its own worktree set (`ROOT/.tracks/tip-check-<shard>`):

| Shard | What it runs | Typical time |
|---|---|---|
| `root-plain` | `go test ./...` of the sidecar root module, untagged | 2-4 h |
| `root-hooks` | the same with `-tags sidecar_testhooks` | 2-4 h |
| `modules` | cli, smtpproof and mlsinterop in both profiles, then the leak leg | 1-2 h |
| `rules` | `check/` with `-tags sidecar_check` (every rule and leg) | 1.5-2.5 h |
| `companions` | server, sdk and minio checks | 4-12 h |

**Start a shard** under the coordinator’s supervision after confirming no existing copy is active.
Use the direct command with [check-run](handoff/fm1/README.md#shard-recovery) and a fresh attempt path.
Set S to ROOT/.stack and F to S/scratch/lanes/fm1. Check status from another terminal.

```sh
"$F/check-run" "$attempt" "$S/tools/tip-shard" root-plain
"$F/check-run" --status "$attempt"
```

QD-2007 protects each profile across revisions. A lost reporting process leaves its attempt unverified.
While the profile remains active or inspection is uncertain, preserve the logs and worktree and monitor them
before any restart. A later writer may belong to a different attempt.

Run all five shards. The stock shard owns its shared profile log and state across revisions (QD-2007). Keep that single writer. Independent checks on private inputs and outputs can run alongside it under [QD-2259](#parallel-acceptance-checks-qd-2254).

A shard loops by itself: when the tip moves it tests the new tip, and it waits a minute between looks. **It exits 1
on its first red** and writes:

- `ROOT/.stack/state/tip-shards/<shard>.txt`: one line per run, `<sha> green|red <time> <seconds>`;
- `ROOT/.stack/scratch/tip-shards/<shard>/<sha>.log`: the full log. `grep -E '^--- FAIL|^FAIL|^panic:'` it.

`ROOT/.stack/scratch/lanes/fm1/tip-red` prints every shard's last result. The lanes read it before landing.

**When a shard goes red:**

1. Read the failures in its log, and find the commit that brought them in:
   - the shard's last green sha is in its state file;
   - `git log --oneline <green>..<red>` in `ROOT/sidecar`;
   - each `land-batch-N/BATCH.md` names its members.
2. Open a fix track (`tip-reds-<area>-<HHMM>`), fix the cause, and run the failing tests in both profiles. Never weaken
   a test or a rule to make it pass. Then land it with `track-sync` and `track-land --merge`, and record it with
   `done`.
3. Append "fixed, landed as <commit>" with the cause to `ROOT/.stack/state/fm1/tip-red.md`.
4. Start the shard again. A restarted shard reruns the tip it last saw red, then moves on to the newest.

Use the dedicated repair prompts referenced in section 12. Compare any known baseline failure against
the pinned sources before assigning it to its owner (QD-1486). Record intermittent failures with the
conditions, attempts and counts. Investigate the cause and verify corrections under those conditions.

**One full pass at the end.** When the board is done, run `ROOT/.stack/tools/tip-check` once over everything (section
12, step 7).

## 9. Concurrent compiles, memory and machine load

The Mac has 14 CPUs and 64 GB of memory. On 2026-12-14 at 10:52 it **kernel-panicked**: seven Go compiles of the big
sidecar root package ran at once, at 10-12 GB each. Since then, compiler and physical-pressure safeguards keep load in check. QD-2259 removes artificial test admission limits.

1. **The compile gate.** `lowgo` passes `-toolexec=ROOT/.stack/tools/compile-gate`, so every compile waits for a slot:
   - at most **3 big** compiles (`ROOT/.stack/state/compile-slots`), where big means a package listed in
     `state/compile-big-packages`;
   - at most **6 small** ones (`state/compile-slots-small`).

   This is the owner's limit ("limit the number of parallel compile processes to 3", then "3 big + 6 small", QD-1845).
   `land-batch-*` tracks get priority (`state/compile-priority-tracks`).
   - A build that seems stuck with `compile-gate` processes waiting is queued, not hung. Waits of 5 s or more are
     logged in `state/compile-gate.log`.
   - Never kill `compile-gate` processes, never delete or edit `ROOT/.stack/locks/compile/*`, never pass your own
     `-toolexec`, and never set a `GOFLAGS` that drops it.
2. **heavy-slot.** Run the heaviest jobs through `ROOT/.stack/tools/heavy-slot <command>`: landcheck, check's rules,
   whole-package tests of the sidecar or sdk root package, gomobile, AAR and Gradle builds.
   - QD-2259 removes ticket ordering and test-slot quotas. The wrapper records its process and command for observation, starts when kernel pressure is normal and resumes automatically after a real pressure hold. Existing admitted wrappers, tickets and records remain intact.
   - The previous `state/heavy-slots` and `state/heavy-slots-tip` pool settings applied to the earlier wrapper. New admission uses no slot count.
3. **mem-guard**, the emergency backstop. It watches Go `compile` processes, and:
   - it lets at most 3 big ones (over 3 GB) and 9 in all run at once, pausing newer ones with SIGSTOP (state `T` in
     `ps`) and resuming them in order;
   - under critical memory pressure it pauses the youngest big compile.

   Every action is a line in `ROOT/.stack/state/mem-guard.log`. Never send SIGCONT yourself. A paused compile does not
   use up `go test -timeout`, but it does use up an outer `timeout` wrapper.

### Parallel acceptance checks (QD-2254)

Run all ready independent checks, profiles, trials and groups concurrently, including during delivery
(QD-2258 and QD-2259). The assigned owner checks exact inputs, private outputs, fixture independence
and real safety before starting ordinary in-scope checks. Apply no numerical test quota, separate
routine pre-admission review or unrelated success requirement. Keep one owner per change. Preserve
submitted work, selectors, access requirements and all final suites. Confirm actual starts, resource
use and errors against live job identities. Correct scheduling errors without duplicating running work.

Freeze inputs and isolate writes, fixtures, temporary directories and logs. Independent [repair trials](handoff/fm1/LANES.md#repair-cycle-qd-2201)
and broader groups may start together. Record every required observation and independently verify
all results before acceptance. Serialize genuine shared-state or timing-dependent steps and reserve
exclusive resources when needed. A no-DB local server check may coexist with an exclusive service run
when the exact reciprocal peer identities and disjoint fixtures are verified by the actual guard. Keep
one real database writer and reject unknown overlaps. Preserve active sealed guards. Wait for relevant
jobs before changing their checkout or advancing dependent work. Keep separate receipts with pins,
command, profile, selector, log and exit. Reconcile failures, unrun checks and actual coverage.

**Physical safeguards (QD-2256 and QD-2259).** Assess kernel pressure, available memory, free
space on the internal and working volumes, and current swap use and trend. Keep actual compiler,
memory and disk safeguards. Stable residual swap alone does not block admission. Hold new work
when physical emergency protection requires it and resume on recovery. Preserve timing, fixture
requirements, started attempts and original receipts. The W50 and W99 historical recovery plans
required normal pressure, 40% available memory, 15 GiB free internally and more than 20 GiB free
on Extend in every sample. Preserve those sealed plans and evidence; do not use their numerical
thresholds as an unrelated future test scheduling gate.

**Build and pressure safeguards.** Keep the compile limits above. If swap is high, mem-guard
reports long compile pauses or internal disk space drops below 10 GB, avoid starting new big builds
by hand and check the safeguards. Never raise compile limits without asking the owner.
For build-only work on one item, use separate commands and isolated outputs for the two root profiles. They may run concurrently under the compiler safeguards. Use `-run` for focused
tests. Leave the full sidecar module suite to the shards.

### Repeated acceptance checks (QD-2251)

For eligible focused repeats, compile once per frozen package and profile. Record the source revisions
and trees, companions, generated inputs, overlays, fixtures, toolchain, build flags, working directory
and effective test settings without exposing secrets. Preserve snapshot and CI filters, timeouts
and fixture resets. Keep mandatory commands intact. Use the original command if you cannot prove
equivalent execution, isolation, environment and coverage or if the evidence reader needs its output.

Run this plain example from the pinned package directory. Set `T` and `F` as in
[LANES.md](handoff/fm1/LANES.md) and `evidence` to a private directory on Extend, all absolute.
Substitute the exact selector and settings. First compare the test environment with the original
`lowgo test` in each profile. On this host the shell below restores the extra toolchain entry in
`PATH` and unsets `GOROOT` and `GOTMPDIR` for an ordinary package. Verify `TMPDIR` and all overrides.

```sh
(
    set -eu
    d=$(mktemp -d "${evidence:?}/focused.XXXXXXXX")
    printf '%s\n' "$d"
    bin="$d/focused.test"
    pkg=$("${T:?}/lowgo" list -f '{{.ImportPath}}' .)
    "${F:?}/check-run" "$d/build" "$T/lowgo" test -c -o "$bin" .
    chmod 500 "$bin"
    shasum -a 256 "$bin" > "$d/binary.sha256"
    pids=
    for n in 1 2 3
    do
        shasum -a 256 -c "$d/binary.sha256"
        mkdir "$d/tmp-$n"
        "$F/check-run" "$d/run-$n" "$T/lowgo" tool test2json -t -p "$pkg" \
            /bin/sh -c 'PATH="${GOROOT:?}/bin:$PATH"; export PATH; unset GOROOT GOTMPDIR; TMPDIR=$1; export TMPDIR; shift; exec "$@"' \
            sh "$d/tmp-$n" "$bin" -test.v=test2json -test.paniconexit0 -test.count=1 -test.timeout=10m \
            -test.run '^TestFocusedRepeat$' &
        pids="$pids $!"
    done
    status=0
    for pid in $pids; do wait "$pid" || status=1; done
    shasum -a 256 -c "$d/binary.sha256"
    exit "$status"
)
```

Keep the binary immutable. For another selector use fresh attempt paths with the same verified
binary. For hooks start a new directory and add `-tags sidecar_testhooks` to both `list` and
`test -c`. Recheck pins before each use. Stop on drift and rebuild on changed inputs.

Link each build and run to its pins, command, `result.json` and `output.log`. For each trial require
a fresh process, finished exit zero, `run` and `pass` events for the exact test and a package pass.
Exclude skips, cached and unmatched results. The [repair cycle](handoff/fm1/LANES.md#repair-cycle-qd-2201)
requires three consecutive individual passes per affected configuration before acceptance. Independent
trials and groups may overlap (QD-2258 and QD-2259). Record honest execution order and isolate
state. Use sequential trials when the actual behavior or fixture depends on that order. A single
process with `-test.count=3` cannot establish fresh-process observations.

Plan [compatible batches](handoff/fm1/README.md#batch-ready-checks-qd-2248) before submission.
Move builds or vet outside a service reservation only when independent of its setup and ordering.
Keep installed checks, service ownership, FIFO delivery claims and physical safeguards. Map every original
check to its inputs, results and members across both parts. Run any missing coverage.

The independent reviewer can check sealed inputs and finished members while tests run. Before
[publishing acceptance](handoff/fm1/README.md#verify-local-deliveries-separately), recheck live
dependencies, pins, receipts and attempts against the complete individual, merged and final evidence.
Reopen affected work on drift. Keep all five final shards and the combined `tip-check`.

## 10. Disk space

**What fills disks:**

- lowgo's build cache on Extend (`/Volumes/Extend/urnetwork-sidecar/work`), about 20 GB an hour under full load;
- Go work directories in `work/gotmp`;
- track worktrees (each a few GB);
- test temp files.

**disk-keeper** (always running) handles the routine:

- It trims build caches according to each volume's available space. Extend keeps a day of cache entries while more than 1 TB is free.
- It checks the process list and open files before removing abandoned Go work directories or completed TLC state. The [liveness check](handoff/fm1/keeper-in-use.sh) protects queued compilers even before they open files. Keep directories when inspection fails.
- Worktree pruning is separate. Preserve all evidence, including scratch files and unlanded work.

**Safe cleanup, by hand, when a disk is low:**

1. Check free space on the affected volume with `df -h`. Use `du -sh` on an explicit, verified
   physical directory when you need its size. Avoid shell globs that can leave a command with no path.
2. Review named finished worktrees. The bulk `worktree-prune` command invokes legacy track discovery
   even in a dry run. That discovery can follow unchecked track aliases. Use explicit physical paths and
   the current board. Check the track, peer, registered Git worktree and retained branch before inspection.
   Leave open waves, active users, frozen inputs, unresolved receipts and unlanded work in place.
3. For each eligible worktree, verify landing on the receiving branch, zero commits ahead and a clean
   status including untracked files. Preserve ignored evidence. If any inspection fails, keep the
   worktree in place. Recheck immediately before using `git worktree remove` without force
   from the owning repository. Keep the branch so `track-new` can reopen it.
4. Apply the same checks to old `land-batch-*` and `tip-reds-*` worktrees. Reconcile any missing
   registration against the specific volume and checkout before touching its metadata.
5. The internal disk is mostly swap and other people's data. Free it by loading less (section 9), not by deleting.

**Never delete:**

- anything under `/Volumes/SidecarFast`, `/Volumes/Data`, `ROOT/.stack`, or `/Volumes/Extend/urnetwork-sidecar/tmp`
  (evidence; earlier runs' receipts);
- `split1-handoff-*`, `pydeps`, or `work/gomodcache` (the toolchain);
- lock or slot files;
- anyone's track that is not landed;
- `~/Library/Caches/go-build` without asking the owner (deleting it broke things once);
- `~/go/pkg/mod` (the fallback module cache and the 1.27.4 rollback toolchain).

Before you restart or change any tool that deletes things, read what its folders hold.

## 11. Questions, decisions and the owner

### 11.1 Questions from agents

Use the [question format in the brief](handoff/fm1/BRIEF.md#decisions) for each new decision and continue
with the recommendation.

1. List the files not yet recorded: `ROOT/.stack/scratch/lanes/fm1/unrecorded-questions`.
2. Check each recommendation against the task and existing decisions. Apply it and continue. Record it under
   the owner's standing acceptance with `python3 -I ROOT/.stack/scratch/lanes/record_auto.py <stem>`.
   Preserve a copy before correcting any malformed headings. Only use record_owner.py for a direct answer.
3. Document each new decision with its QD number, effect and acceptance criteria in DESIGN-COMPUTE.md or
   DESIGN-UI.md. Include the applicable section of any other document that needs a follow-up. Notify the
   affected lanes and verify the recorded behavior. The last number used at the original pause was QD-1933.

### 11.2 External requirements

Record recommended decisions as above. Keep live actions and claims of completion dependent on the
corresponding authorization, resources and evidence. Use local fixtures and gated implementations until then.

- `ROOT/.stack/scratch/amendments-audit-1217/AUDIT.md`, "## Owner items": 25 items (accounts, counsel, signing
  ceremonies, store listings, Chutes funding, harness vendor accounts, and so on). Items 22 and 23 are already holds in
  lane 44.
- `ROOT/.stack/scratch/beta-1216/OWNER-ITEMS.md`: the Burner and Bot beta's launch items. Review them once lanes
  53-56 are done and `mmm/design/sidecar-beta/PARITY.md` is written, in the file's order.
- The holds that require real evidence include the following.
  - K-104..K-110: Android release signing, the Firebase project, the enclave image, private benchmark fixtures, the
    TEE provider commitment;
  - QD-1772: the owner's live check of the OpenAI and xAI sign-in pages;
  - QD-1755: the Linux GUI run;
  - real devices and hosted services.

### 11.3 Things the owner already decided that you will meet

- QD-1830 and QD-1850: quick check plus batch landing, with full tests on the tip shards.
- QD-1838: the second pass is folded into the design documents now.
- QD-1835: this run owns all sidecar work, mmm and ur.io included.
- QD-1836: Partner P is deferred.
- QD-1845: 3 big + 6 small compiles.
- QD-1888: two P-256 exceptions.
- QD-1894: main merged into sidecar, never the reverse.
- QD-1911: config's LFS objects are kept, with no further LFS downloads.
- QD-1916: Pro is month-first.
- QD-1926: the core merge lands on quick checks.
- QD-1931: the Terms credits English is approved, but counsel and the effective date stay owner items and nothing is
  published.

`ROOT/.stack/decisions/RESOLUTIONS.md` has every answer.

### 11.4 Pushing (only with the owner's OK)

When the owner says to push:

1. Read `ROOT/.stack/tools/checkpoint-push`'s header and `ROOT/.stack/state/pushes.txt`.
2. Review the secret-scan holds it prints.
3. Apply only the overrides explicitly authorized for this checkpoint. Earlier approvals have expired.
4. Push only `sidecar` branches. Pushing connect's `sidecar` needs its own yes (QD-1872).

## 12. The order to finish the work

Do these roughly in order. Steps 1-4 can run at the same time.

1. **Tip repairs.** Check the live results before resuming the section 3.4 fixes. Use the dedicated
   `--codex --role` briefs for `tip-1200` (root, modules and rules), `tip-0640` (iOS) and `tip-0710` (SDK).
   Restart the affected shard after each verified repair.
2. **Main merge.** Confirm the server merge (`server`), restart the companion shard as needed, then finish
   the Android and localization merge (`android`) per section 3.3. Verify existing receipts before repeating any step.
3. **Batch lander.** Keep one lander running as in section 7.
4. **Design fold.** Use the `fold` brief and QD-1958. Verify the cumulative candidate and all 27 receipts.
   Confirm all nine heads on the receiving sidecar and verify the `design-second-pass-fold-run` receipt
   including repo@commit references. This releases the corresponding prerequisites for lanes 57–61.
5. **Lane work.** Refill available capacity from live readiness per section 6. Regularly report the overall bar.
   Monitor resource guards, questions, shards, failed receipts and interrupted workers. Record material changes in RUNS.md.
6. **Decisions and external requirements.** Apply section 11. Record recommended decisions in the ledger
   and design documents. Check the beta launch requirements after lanes 53–56 and their parity check.

7. **When `board-progress` says everything is done** except deferred and owner-blocked tracks:
   - make sure all five shards are green on the last tip;
   - run `ROOT/.stack/tools/tip-check` once in the background (several hours) as the final full pass, and fix what it
     finds.
8. **Close out.**
   - Update `ROOT/sidecar/REVIEW-HANDOFF.md` and `ROOT/sidecar/INTEGRATION.md`, if their targets changed, through a
     docs track.
   - Write a short `FINALIZE3.md` or a section at the end of this file: what landed, what is blocked on the owner, and
     the push state.
   - Leave the work local unless the owner explicitly authorizes a checkpoint per section 11.4.

## 13. Every open track, lane by lane

Generated at the pause from the lane files, the status files and the track worktrees. "Work already on its branch"
counts commits on `sc/<track>` that are not on `sidecar`: read them before starting, since that work is done. A
`WIP on <track>` commit is unqualified work saved at the pause (section 3.5). Run `board-progress --open` for the live
list.

#### Lane 20-mail-tail: Tail of lane 08-mail, moved forward (1 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/20-mail-tail.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `storage-mail-remote-send` | split-pending | waiting | sidecar 67a311cfe (+10) | split1-receive, storage-mail-outbox, storage-mail-remote-apps | Lane 08-mail keeps its entry and only verifies it after you finish. Earlier items of lane 08-mail may be its prerequisites: check them with wait-done and do the independent work first. SPLIT1 pending track. Split-host predecessors (land/deps.json): storage-mail-outbox, storage-mail-remote-apps, ... |

#### Lane 25-signatures-tail: Tail of lane 05-signatures, moved forward (2 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/25-signatures-tail.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `sig-tickets` | split-pending | waiting | connect e65d8bd4 (+1), server 80dcaf02f (+4), sidecar fdf288b12 (+10) | split1-receive, sig-session-proof | Resumed 2026-12-15 20:15 after the weekly usage limit cut this item off around 19:05 (a new account is logged in). Read the track's status file first (Status first). Continue from the existing commits and any uncommitted changes on the track; redo nothing; never reset or discard work. Moved here ... |
| `sig-fs150` | split-pending | waiting | server da5213a3d (+1), sidecar 1f6ba1888 (+2) | split1-receive, sig-session-proof, sig-tickets | Lane 05-signatures keeps its entry and only verifies it after you finish. Earlier items of lane 05-signatures may be its prerequisites: check them with wait-done and do the independent work first. SPLIT1 pending track. Split-host predecessors (land/deps.json): sig-presence, sig-session-proof, ... |

#### Lane 33-mixed-tail: Tails of lanes 21, 20, 19 and 09, moved forward (1 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/33-mixed-tail.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `storage-mail-paired-wake` | split-pending | waiting | sdk cf17480f (+3), server 9a6c17082 (+3), sidecar 859f6b9f6 (+4) | split1-receive, storage-mail-remote, storage-mail-remote-apps | Resumed 2026-12-16 23:30 after the weekly usage limit cut this item off around 21:50 (a new account is logged in). Read the track's status file first (Status first): if it is landed, verified or queued, do no work and return that status. Otherwise continue from the existing commits and any ... |

#### Lane 41-followups-f: Owner-allowed T3 MinIO run and the skill_read defaults (QD-1871, QD-1869) (1 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/41-followups-f.json` (2 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `harness-skill-read-defaults` | component | not-started | sidecar 20bca93c5 (+7) | - | QD-1869 (harness-skills-mail-core-line-move, option 1): T24's remainder. Register skill_read by default in the Harness, list the set's area skills in its system message and in MCP skill_read, and turn on the built area skills by default in SkillSettings.Installed. Then move the core's lines for ... |

#### Lane 43-design-1216-a: Entry 23's ledger and hosted storage: the schema for entries 23 and 25, the storage charge, the retention reserve, the month reserve and the smallest shapes, storage after a fall, custom domains on every plan (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/43-design-1216-a.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `tier-month-reserve-shapes` | component | waiting | server bcae8fb96 (+3), sidecar 5395e05f1 (+4) | tier-ledger-schema-1216, tier-storage-retention-reserve, bal-m14-01 | Resumed 2026-12-16 23:50 after a Claude Code restart stopped every agent mid-item. Read the track's status file first (Status first): if it is landed, verified or queued, do no work and return that status. Otherwise continue from the existing commits and any uncommitted changes on the track; ... |
| `tier-storage-plan-rules` | component | not-started | server c97b24d2b (+2), sidecar ce966997a (+2) | tier-storage-charge, tier-storage-retention-reserve | Who stores where, and hosted copies after a fall. Design: entry 23 §48.11 "Who stores where", "What changes for Team", "Moving to the new rules" and the reserve's bullets "Where it applies" and "A fall from a paid plan" (Q-TIER-36: "Stay charged and reserved (Recommended)", decided 2026-12-16, ... |
| `tier-custom-domains` | component | not-started | none yet | - | Custom domains and the network's features on every plan (M9). Design: entry 23 §48.4's custom-domain and feature lines (CO-130, CO-131; D-TIER-26, D-TIER-27; R-TIER-16, R-TIER-17), Appendix D item 50; the entry governs only the "Team only" lines (R-CTX-20, R-DNS-3, R-TLS-6, D-DNS-9, owner ... |

#### Lane 44-design-1216-b: Entry 23's plans, purchases and client: tiers with Pro and the month's grant, credits by card and crypto, pay as you go and Team billing, the bench's hit rate and alarms (entry 25), the sdk, CLI and upsell, the Android sheets (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/44-design-1216-b.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `tier-plans-pro-grant` | component | waiting | server dc0d4d69b (+10), sidecar 6cef15591 (+9) | tier-ledger-schema-1216 | Design amended 13:35 (BUILD-DELTA.md item 5): grants no longer 'never expire'; they last until the balance expires (CO-140, D-TIER-39). The expiry itself is built by tier-credit-expiry in lane 52. (/Users/builder/urnetwork-sidecar/.stack/scratch/design-merge-sidecar-1335/BUILD-DELTA.md) Resumed ... |
| `tier-credits-card-crypto` | component | waiting | server 39bbefd1f (+14), sidecar da5475227 (+14) | tier-ledger-schema-1216 | Resumed 2026-12-16 23:30 after the weekly usage limit cut this item off around 21:50 (a new account is logged in). Read the track's status file first (Status first): if it is landed, verified or queued, do no work and return that status. Otherwise continue from the existing commits and any ... |
| `tier-paygo-team` | component | not-started | none yet | tier-ledger-schema-1216, tier-plans-pro-grant | Design amended 13:35 (BUILD-DELTA.md item 6): pay-as-you-go blocks restart the year (CO-140); a Team has one expiry date; built by tier-credit-expiry (lane 52). (/Users/builder/urnetwork-sidecar/.stack/scratch/design-merge-sidecar-1335/BUILD-DELTA.md) Pay as you go, and a Team's usage billing. ... |
| `cache-bench-alarms` | component | not-started | none yet | cache-hit-rate | The bench's hit rate and the cache's alarms (entry 25). Design: entry 25 §50.5 (measuring the hit rate: the bench, the 95% goal, the 80% floor, the bench's and the fleet's drops) and §50.4's template probe; D-CACHE-2, D-CACHE-3, D-CACHE-7's bench half; Q-CACHE-2. Handoff: PROMPT-CACHE-HANDOFF.md ... |
| `tier-sdk-cli-upsell` | component | not-started | none yet | tier-plans-pro-grant, tier-credits-card-crypto, tier-paygo-team, tier-price-list-live | Design amended 13:35 (BUILD-DELTA.md item 7): Balance shows the expiry date; `ur compute status` and `--prices` show it and the price list's new Context and Max output columns. (/Users/builder/urnetwork-sidecar/.stack/scratch/design-merge-sidecar-1335/BUILD-DELTA.md) The tiers route, the sdk, ... |
| `tier-apps-sheets` | component | not-started | none yet | tier-sdk-cli-upsell | Design amended 13:35 (BUILD-DELTA.md item 7): T65 no longer says 'Credits never expire'; Balance shows the expiry date (CO-140). (/Users/builder/urnetwork-sidecar/.stack/scratch/design-merge-sidecar-1335/BUILD-DELTA.md) The apps' plan sheets and compute screens. Design: entry 23 §48.15, §48.16, ... |

#### Lane 45-design-1216-c: Entry 25's prompt cache on the request path: the prefix contract, the hit rate on the device, Harness affinity, the TEE pin and routing keys, markers and provider forms; entry 24's reviewer behind its owner gate (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/45-design-1216-c.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `cache-affinity-pin-keys` | component | not-started | sidecar 97a508af5 (+12) | cache-hit-rate | The TEE pin, gateway placement and routing keys (M12b). Design: entry 25 §50.6 (affinity: every call where its prefix is warm); D-CACHE-8, D-CACHE-9 (children), D-CACHE-20, D-CACHE-21; Q-CACHE-18 ("Pin before the merge"); it brings forward entry 21's D-TEE-8 per-run pin only (the two-instance ... |
| `cache-markers-forms` | component | not-started | none yet | cache-hit-rate, cache-affinity-pin-keys | Markers, provider forms, retention and the gateway's Messages front (M12b, M13b). Design: entry 25 §50.9 (until the second pass: the shortest retention, no pings) and §50.10 (markers, provider forms and the gateway); D-CACHE-13, D-CACHE-14, D-CACHE-15, D-CACHE-18, D-CACHE-26, D-CACHE-27's ... |
| `irev-reviewer` | special | not-started | none yet | - | Entry 24, the independent reviewer at delivery, apart from the mentor (CO-132 to CO-134): §49.4 to §49.14, D-IREV-1 to D-IREV-12, IREV-1 to IREV-12. There is no handoff note for it. Owner gate first, before any code: the owner answered Q-IREV-14 "Second pass (Recommended)" (CO-134, entry 24's ... |

#### Lane 46-design-1216-d: Prices and the products page: entry 23's live price list and frontier comparison, ur.io's products page and stack (mmm), entry 25's cache-write prices and D-CACHE-25's cached-price check (1 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/46-design-1216-d.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `cache-price-check-dcache25` | component | waiting | server 5ccf30faf (+3), sidecar 23bc4b255 (+6) | cache-write-prices | Resumed 2026-12-16 23:30 after the weekly usage limit cut this item off around 21:50 (a new account is logged in). Read the track's status file first (Status first): if it is landed, verified or queued, do no work and return that status. Otherwise continue from the existing commits and any ... |

#### Lane 53-beta-server: Burner and Bot beta, server and config: the waitlist tables, request and leave, early_access on the plan, the gates, the daily admission job, bringyourctl early-access and its metrics, early_access.yml (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/53-beta-server.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `beta-server-schema` | component | waiting | server f621210e1 (+2) | main-merge-server-1216 | The beta's storage and model layer; every other beta item builds on it. Handoff §4.1 (Migration, Deletion, Never store IPs), §5 (position and waiting); spec §3 (Tables and routes, The pause, Safe to rerun's run row, Place in line), §6 (what the waitlist stores, deletion, retention), §1.3 and ... |
| `beta-server-routes-plan` | component | not-started | none yet | main-merge-server-1216, beta-server-schema | Request, leave and the plan field. Handoff §4.1 (Routes, Plan field, Never store IPs), §5 (all of it); spec §2 steps 1, 2, 5 and 9, §3 (Tables and routes, Who can't be admitted, Place in line), §4 (each state, as the server answers it), §6, §10 (the four closed-schema client events); decisions ... |
| `beta-server-gates` | component | not-started | none yet | main-merge-server-1216, beta-server-schema | Admitted accounts turn the sidecar on. Handoff §4.1 (Gates); spec §1.3 (the sidecar gates and GET /sidecar/availability), §2 step 7 and 'Why the account decides, not the build', §11 step 2; decisions Q1, Q3. Build in server: an admitted network_early_access row for program sidecar counts as ... |
| `beta-server-admit-job` | component | not-started | none yet | main-merge-server-1216, beta-server-schema | The daily admission job. Handoff §4.1 (Daily job); spec §3 (What it does, Safe to rerun, Dry run first, Who can't be admitted, The pause); decisions Q4 to Q9, Q20; G3, G4. Build in server: a taskworker task RunOnce("early_access_admit") in the reengagement scan's shape ... |
| `beta-server-ctl-metrics` | component | not-started | none yet | main-merge-server-1216, beta-server-routes-plan, beta-server-admit-job | The operator's controls and the numbers. Handoff §4.1 (bringyourctl early-access, Metrics); spec §3 (The pause, Dry run first, By hand), §10 (server counts); decisions Q7, Q8; G11. Build in server: bringyourctl early-access with these commands. pause --program=sidecar ... |
| `beta-config-early-access` | component | not-started | none yet | main-merge-ops-1216, beta-server-schema | early_access.yml in each environment. Handoff §4.2; spec §3 (Config), §8.1 and §8.2; decisions Q5, Q7, Q10, Q11, Q12. Build in config: <env>/early_access.yml for each environment that carries sidecar.yml or onboarding.yml (main, canary and local on sidecar today; check the list after ... |

#### Lane 54-beta-clients: Burner and Bot beta, the shared client pieces: the strings in localizations, the sdk's early_access, and Android's Play testing build (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/54-beta-clients.json` (3 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `beta-strings-draft` | component | waiting | localizations 66fccdcc (+2) | main-merge-android-1216 | The beta's strings, in the single source. Handoff §4.4 (all of it) and §2's Q2 and SB-4; spec §5 (the whole copy table) and §4 (which state shows which line); GROWTH-GUARDRAILS G8, G10, G13. The privacy-policy line (spec §6) is the owner's, not a key here. Build in localizations (keys/*.yaml, ... |
| `beta-sdk-early-access` | component | waiting | sdk 9f980534 (+3) | main-merge-core-1216, beta-server-routes-plan | The sdk's side. Handoff §4.3; spec §2 steps 5 and 9, §4 (the beta build column), §10 (the four events); decisions Q1, Q9, Q18, Q19, SB-3. Build in sdk: parse early_access.sidecar from the plan response beside Experiments (api.go:2133-2204's balance result and onboarding_api.go:218's ... |
| `beta-android-testing-build` | component | waiting | android c3edc86f9 (+380) | main-merge-android-1216, main-merge-core-1216, beta-strings-draft, beta-sdk-early-access, beta-server-gates | Android's Play testing build. Handoff §4.6 (the android row and the parity rule) and §2's Q1, Q11, Q14, Q15, Q18, Q19; spec §4 (the beta build column), §5's copy, §7 (Play testing tracks, Deceptive Behavior and App access), §9 (the android row); G9, G10, G12. Read the answer to ... |

#### Lane 55-beta-urio: Burner and Bot beta, ur.io: the /install card, /app beta mode, the /products note, and the /burner, /bot and /cli pages (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/55-beta-urio.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `beta-urio-install-card` | component | waiting | mmm ed14b3407 (+4) | main-merge-mmm-1216, beta-strings-draft, beta-server-routes-plan | The /install card. Handoff §4.5 (/install, Never put the TestFlight link in public output, Measurement, Site checks) and §2's Q2, Q3, Q10, Q12, Q13, Q14, Q18, SB-3, SB-4; spec §4 (the /install column), §5, §8 points 2, 3 and 5, §10 (the events); the mockup design/sidecar-beta/index.html and its ... |
| `beta-urio-app-mode` | component | waiting | mmm df1d81155 (+7) | main-merge-mmm-1216, beta-urio-install-card | ur.io/app's beta mode. Handoff §4.5 (/app) and §2's Q1, Q9, Q19; spec §2 step 8, §4 (the ur.io/app column), §5 (the /app explainer, the banner, the ur.io/app row, the honesty line), §9 (the ur.io /app row). Build in mmm/ur.io/react/src/app, from planStore.js's early_access ... |
| `beta-urio-products-note` | component | waiting | mmm 94c1ea7e1 (+7) | main-merge-mmm-1216, beta-urio-install-card, tier-products-page, tier-frontier-compare, tier-products-stack | The /products note, and the old box's strings. Handoff §4.5 (/products); spec §4 (the /products column), §5 (the /products note and its waiting form); Q14. Build in mmm: the beta note under Burner and Bot on /products (pages/Products.jsx), 'Burner and Bot are in beta…', with Request beta linking ... |
| `beta-urio-burner-bot-cli-pages` | component | waiting | localizations 84b47677 (+4), mmm 6323f9cd8 (+12) | main-merge-mmm-1216, beta-urio-install-card, beta-strings-draft, tier-products-page, tier-frontier-compare, tier-products-stack | The /burner, /bot and /cli pages, published indexable. Handoff §4.5 (/burner, /bot, /cli) and §2's Q16 and Q20 (the honesty line stays until the audit); spec §1.1 ('Not built anywhere: the new site'), §5 (the honesty line), §11 step 4. Build in mmm/ur.io/react: /burner and /bot from the mockups ... |

#### Lane 56-beta-apps-support: Burner and Bot beta outside the run's branches, and the parity check: factury's support notes, KB and release text, Apple's TestFlight build, the cross-app parity note (2 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/56-beta-apps-support.json` (3 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `beta-apple-testflight-build` | special | waiting | apple 50a30432 (+2) | main-merge-core-1216, beta-strings-draft, beta-sdk-early-access | Apple's TestFlight beta build. Handoff §4.6 (the apple row and the parity rule) and §2's Q1, Q3, Q10, Q12, Q13, Q15, Q18, Q19; spec §4 (the beta build column), §7 (Apple 2.2, 2.1(a), 3.1.1, purchases in test builds), §8, §9 (the apple row). apple has no sidecar branch in ROOT, has never been ... |
| `beta-parity-check` | special | waiting | mmm b6fe8c975 (+1) | main-merge-mmm-1216, beta-urio-install-card, beta-urio-app-mode, beta-urio-products-note, beta-urio-burner-bot-cli-pages, beta-android-testing-build, beta-apple-testflight-build | The cross-app parity check, with the desktop and extension notes. Handoff §4.6 (the windows, linux and browser extension rows; the owner's rule: one shared spec, per-app work, and a cross-app parity check before reporting done) and §8 (done when); spec §9 (the whole table), §1.4 (Desktop: no ... |

#### Lane 57-design-fold-28-30: Design fold of second-pass entries 28 to 30: settle entry 28's two open reviews, then fold entries 28, 29 and 30 into DESIGN.md, DESIGN-COMPUTE.md, DESIGN-UI.md and INTEGRATION.md (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/57-design-fold-28-30.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `fold-28-open-reviews` | special | waiting | sidecar 4b879702e (+3 WIP) | design-second-pass-fold-run | AU-01. Settle entry 28's two open reviews in the entry's own text before fold-entry-28-scope folds it. Source: DESIGN-SECOND-PASS.md entry 28, "First-release choices for compute, mail and support" (heading at line 13969 on 624981ebc): its status line ("The cache-salt assertions in MODEL-4 and ... |
| `fold-entry-28-scope` | special | not-started | none yet | design-second-pass-fold-run, fold-28-open-reviews | AU-02. Fold DESIGN-SECOND-PASS.md entry 28 (line 13969; CO-144; QD-1629..1694 and QD-1747; DESIGN-COMPUTE-AMENDMENTS.md "The later capture"), with items 9 and 12 as fold-28-open-reviews settled them. Apply its "Changes to the current text" items 1-17, its "Folding and test changes" (Appendices ... |
| `fold-entry-29-attached` | special | not-started | none yet | fold-entry-28-scope | AU-03. Fold DESIGN-SECOND-PASS.md entry 29, "Running work in attached harnesses and managing integrations" (line 14281; CO-52; QD-1500..1824), status "draft, live conformance pending": fold it now; live conformance stays a stated condition in the folded text (InstallHarnesses gated on live ... |
| `fold-entry-30-notices` | special | not-started | none yet | fold-entry-29-attached | AU-04. Fold DESIGN-SECOND-PASS.md entry 30, "Launch disclosures, team accounts and Android mail" (line 14617; CO-145; QD-1493..1750), status "draft, service and SDK dependencies pending": fold it with those dependencies stated. Its contents (AUDIT.md AU-04): launch disclosures and the §2.8 rows; ... |

#### Lane 58-design-fold-wire: Design fold of wire numbers and Appendix D: kind 30's renumbering, §2.6's Algorithms rows, decision 821's fences, and the Appendix D rows nobody applied, with the owner decisions entered by number (5 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/58-design-fold-wire.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `fold-kind30-thread-renumber` | special | waiting | none yet | design-second-pass-fold-run | AU-05. Kind 30 and CanonicalAction fields 120-129 are double-booked. Design: DESIGN-COMPUTE.md:5392 ("/ 30 / threads_finish"), :5396 and :20197 ("120-129 for kind 30"), :12895 and :20293 (entry 4's fold, 22b6defa5: §16.3, §36.12, Appendix D, K-99). Code: protocol/record.proto:473 ... |
| `fold-trust-algorithms-rows` | special | not-started | none yet | design-second-pass-fold-run | AU-06. DESIGN.md §2.6's Algorithms rows (D-TRUST-14) lack what the owner decided. QD-1843 and QD-1888 (owner, 2026-12-16; LEDGER.json and RESOLUTIONS.md): SSH host keys; the sequence TLS key; what others sign or offer; the widened vendors row; the record log's checkpoints; a device's P-256 key ... |
| `fold-wire-fences-od821` | special | not-started | none yet | design-second-pass-fold-run | AU-07. Write the fences for wire the code declares and DESIGN.md does not. Sources: protocol/design_unfenced_test.go:1201-1420 (testFenceAdditions, testFenceValueAdditions); LEDGER QD-1533, QD-1243, QD-1801, QD-1754; owner decision 821's readings QD-1729..1735, QD-1778, QD-1809, QD-1817, ... |
| `fold-appendix-d-prefreeze` | special | not-started | none yet | design-second-pass-fold-run | AU-08. Apply DESIGN-COMPUTE Appendix D's pre-freeze rows that no fold applied (DESIGN-COMPUTE.md:20313-20322, commits ad4fcae3c, 84a163522 and 469afb5fc; :20171, :20319). CO-53..55: §16.6 secrets of kind `plan`, §17.11 a person's model-call exit, §18.8 the key origin keeping a plan login, §2.18 ... |
| `fold-appendix-d-second-pass` | special | not-started | none yet | design-second-pass-fold-run, fold-kind30-thread-renumber, fold-appendix-d-prefreeze | AU-09. Apply every Appendix D row the folds of entries 1-27 wrote for DESIGN.md and RECORD.md and nobody applied (DESIGN-COMPUTE.md:20197, 20219, 20239, 20247, 20248, 20299, 20300, 20310, 20313 and 20317, and Appendix D item 50, on 624981ebc; re-read Appendix D after the fold run, which adds ... |

#### Lane 59-design-fold-storage-net: Design fold of the built storage, mail, sdk, cloud and connect answers, with DESIGN.md §2.8 (QD-1856's words first) (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/59-design-fold-storage-net.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `fold-storage-answers` | special | waiting | sidecar 2627b9e3e (+11) | design-second-pass-fold-run | AU-10, first because split-verify-06b's schema guard waits on QD-1856's words. Sources: later-pending.md (each entry marked "Names no section"; later-pending.md:3557 for QD-1856), plan/STORAGE-814.md, testFenceAdditions, metadataListAdditions, LEDGER QD-1856 ... |
| `fold-community-mail-answers` | special | not-started | none yet | design-second-pass-fold-run | AU-11. Record the owner's 2026-12-02 answers QD-1680..1684 (LEDGER; decided by the owner): D-QUOTA-18 adopted (§20.7); D-BRIDGE-30 adopted (§17.4); D-TEAM-42's removal clause declined (end unpaired, then re-pair; §7); D-MAIL-22's phone clause (no queued receiver_outbox); paired-device mail wakes ... |
| `fold-sdk-daemon-cloud` | special | not-started | none yet | design-second-pass-fold-run | AU-12. Fold the built sdk, daemon and cloud surface (LEDGER QD-1857..1859, QD-1863, QD-1870, QD-1877, QD-1887; cloud QD-1808, QD-1840, QD-1890; RESOLUTIONS.md gives each answer's exact shape): SidecarStorageFolders RenameFile and RemoveFile (QD-1870); storage.status owner_device and ... |
| `fold-connect-tls-readings` | special | not-started | none yet | design-second-pass-fold-run | AU-13. Fold the connect and TLS sign-in readings. LEDGER QD-1867 (tls_publish version 7 names its predecessor, so one verified transition retires it), QD-1868 (at an Off cutover api ends every charge grant of the endpoint through POST /oauth/endpoint-charges-end, built by tls-signin-br5, ... |

#### Lane 60-design-fold-compute: Design fold of the compute readings: the dropped listener readings, enclave and cloud, budget, tier, cache and TEEP decisions, Harness and programs readings, and stale compute text (5 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/60-design-fold-compute.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `fold-compute-listeners-restore` | special | waiting | sidecar 56eb6d7db (+4) | design-second-pass-fold-run | AU-14. Restore four listener readings compute-amendments-fold dropped (RESOLUTIONS.md:5720-5736, QD-1248..1251; the DESIGN-COMPUTE-AMENDMENTS index at 50d617c3f): Deliver on app hosts through the VPN map; the desc_by enum, v4_uncertain and the LISTENERS and LISTENERS_RESULT bodies; the reach ... |
| `fold-compute-enclave-cloud` | special | not-started | none yet | design-second-pass-fold-run | AU-15. Fold the built enclave and cloud readings (later-pending.md:703, 721-793, 865, 2476, 3124, 3862; QD-1533, QD-1535..1543, QD-1551, QD-1736, QD-1808, QD-1840, QD-1890): the cosigned admission (PROPOSAL_KIND_ENCLAVE); the region on the card; collateral fetch and the evidence path; the GCP ... |
| `fold-compute-budget-teep` | special | not-started | none yet | design-second-pass-fold-run, fold-storage-answers | AU-16. Fold the budget, tier, cache and TEEP build decisions (later-pending.md:802, 2269, 3331, 3340, 3790, 3808, 3880, 3943, 3988; RESOLUTIONS.md:7898-8074: QD-1544, 1713, 1882, 1884, 1892, 1899, 1904, 1836, 1788, 1792, 1793, 1794, 1797, 1831, 1832): budget raises (kind 21) on Community; ... |
| `fold-compute-harness-programs` | special | not-started | none yet | design-second-pass-fold-run, fold-entry-28-scope | AU-17. Fold the built Harness, skills and programs readings (later-pending.md:523, 3070, 3097, 3673; LEDGER QD-1513, 1802, 1805, 1810, 1869, 1841, 1849, 1862): an imported program's history kept untrusted; Messages accepting and ignoring a system message mid-conversation; `ur harness ... |
| `fold-compute-stale-text` | special | not-started | none yet | design-second-pass-fold-run, fold-entry-28-scope | AU-18. Correct stale compute text (DESIGN-COMPUTE.md:17867, :18125, :18129, :20514; LEDGER QD-1678, QD-1649; DESIGN-SECOND-PASS entry 23's Q-TIER-37; DESIGN-COMPUTE-AMENDMENTS.md:37, 95, 134-144). (1) §44.17, §44.3, CO-106's row and Appendix I still say M12b absorbs overruns up to $5; QD-1678 ... |

#### Lane 61-design-ui-mocks-sources: DESIGN-UI rows and mocks (QD-1798 and QD-1799, list size tiers, CN21, the second-pass screens, every screen's states), then the design sources and metadata_list.yml brought up to DESIGN.md (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/61-design-ui-mocks-sources.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `fold-ui-agent-card-sessions` | special | waiting | sidecar d425945c0 (+3) | design-second-pass-fold-run | AU-19. Write two decided rows into DESIGN-UI.md (RESOLUTIONS.md:7939 and 7943; later-pending.md:3034 and 3043): QD-1798: a tap on an agent, in the strip or the feed, opens its card T8, whose runs open its sessions (Q-UI-15's row and T8's); QD-1799: T9 lists sessions with the blank Runs read, ... |
| `ui-mock-cn21-update` | special | not-started | none yet | design-second-pass-fold-run | AU-21, the part due before the merge with DESIGN's M6 (CO-107): DESIGN-UI.md Next item 22. Mock CO-105's screens (DESIGN-COMPUTE §45; entry 17, folded c8f8f8efc) in design/mocks/ui-app.html, continuing the CN series, numbered as in its rows: CN21 for a script install, for a .deb, and Homebrew's ... |
| `ui-list-size-tiers` | special | not-started | none yet | design-second-pass-fold-run | AU-20. DESIGN-UI.md:1003 (Next item 9; Q-UI-93, UI-28's answer) and PROGRESS-HANDOFF.md's "Not done": give every list screen its small, medium and large forms, as only the program list (UI-28, T25) has today: Burner's inboxes, categories and search, Bridge's entries, the agents' feed, a ... |
| `ui-mocks-second-pass` | special | not-started | none yet | design-second-pass-fold-run, fold-entry-30-notices | AU-21, the second-pass screens. DESIGN-UI.md Next items 10 to 21 and 23 (DESIGN-UI.md:996-1017 on 624981ebc): CO-67's, CO-69/70's, CO-72/UI-45's, CO-74/76's, CO-77/81's, CO-78/UI-48's, CO-86/UI-49/CO-88's, CO-89..92's, CO-93's, CO-95/96's, CO-98/100/UI-51's, CO-103/104/UI-52's and CO-108's ... |
| `ui-states-and-mocks` | special | not-started | none yet | design-second-pass-fold-run | AU-21, the design grown into full states. DESIGN-UI.md Next item 2 (every screen's states: loading, empty, error, offline; platform differences, wide windows and foldables, accessibility, copy, and the sdk view controller behind each screen; CONSOLE-HANDOFF.md's "Not done") and the first-pass ... |
| `design-sources-catch-up` | special | not-started | none yet | design-second-pass-fold-run, fold-28-open-reviews, fold-entry-28-scope, fold-entry-29-attached, fold-entry-30-notices, fold-kind30-thread-renumber, fold-trust-algorithms-rows, fold-wire-fences-od821, fold-appendix-d-prefreeze, fold-appendix-d-second-pass, fold-storage-answers, fold-community-mail-answers, fold-sdk-daemon-cloud, fold-connect-tls-readings, fold-compute-listeners-restore, fold-compute-enclave-cloud, fold-compute-budget-teep, fold-compute-harness-programs, fold-compute-stale-text, keys-fs-v0-deliveries, ui-states-and-mocks | AU-22, the last writer-A design item: it waits for every other design track of lanes 57 to 61 and lane 68's keys-fs-v0-deliveries (its waitFor; one that ends blocked or committed-not-landed is reported, not waited on forever). Sources: commit 60938c7dc's message; design/source/README.md ... |

#### Lane 62-cli-update-console: Linux `ur update` (the signed check, the switch, the self-test and rollback, the daily check), the release side (ur-promote, install.sh's layout, packages), and bare `ur` opening the console (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/62-cli-update-console.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `cli-update-daily-check` | component | not-started | sidecar 417b99fae (+1) | cli-update-verify-switch | AU-23's second half: UPDATES-HANDOFF.md rows 9 and 10; DESIGN-COMPUTE §45.8, §45.10, §45.11; D-UPD-9, D-UPD-11, D-UPD-12; DESIGN.md §5.8 (item 19). The daily check: one daemon per person by a lock, a random minute, retries, one GET a day that honors HTTPS_PROXY and names no one (UPD-8); `ur ... |
| `release-update-layout` | component | not-started | none yet | main-merge-ops-1216 | AU-24, the release side of updates (before the merge with M6). UPDATES-HANDOFF.md rows 1 and 4 and the package halves of rows 7-8; DESIGN-COMPUTE §45.6, §45.7, §45.13; DESIGN.md §4.10 (items 8 and 10) and ext-17. Build: (1) build/all/ur-promote.zsh writes latest.json's signed, expires and sizes ... |
| `cli-bare-ur-console` | component | not-started | none yet | - | AU-25. Bare `ur` on a terminal still prints help (cli/commands.go:4: "Bare ur speaks MCP when stdin is not a terminal and prints help on one (owner decision 57)"). The design reverses that (DESIGN-COMPUTE Appendix D's CO-61..63 row at :20318, §7.11; DESIGN.md §16.4 and Q-MCP-2 once lane 58's ... |

#### Lane 63-burner-mail: Burner mail: the mail records check (MAILDNS) from server through sidecar, sdk and `ur mail records`, the Block Wizard, and the Android Burner screens (records, wizard, B8) (5 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/63-burner-mail.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `maildns-records-server` | component | not-started | none yet | main-merge-server-1216 | AU-26, server half. Design: DESIGN.md §15.9.1 (entry 11, CO-86, CO-87, CO-88, UI-49; folded 60938c7dc), §14.6, §2.8's MAILDNS rows (in DESIGN.md's v82 block); DESIGN-UI B1, B21, B22, TM10, TM11; INTEGRATION.md 11.3.31 (MAILDNS-1 to MAILDNS-23). Build in server: §15.9.1's rows and their batched ... |
| `maildns-records-clients` | component | not-started | none yet | maildns-records-server, main-merge-core-1216 | AU-26, the sidecar, sdk and CLI half: GetMailRecords and FixMailRecords in the daemon and the sdk; `ur mail records` (show, and fix with one preview and one yes; cli/commands.go is a shared registry); the devices' key checks (each device's DKIM key posted again or replaced as §15.9.1 says); the ... |
| `burner-block-wizard` | component | not-started | none yet | design-second-pass-fold-run, main-merge-server-1216, main-merge-core-1216 | AU-27. The Block Wizard. Design: DESIGN-SECOND-PASS entry 19 (CO-110, CO-111, UI-53), which the fold run folds as DESIGN.md §15.9.2: wait for entry 19's row to read "folded" (wait-done design-second-pass-fold-run) and build to the folded text; INTEGRATION.md 11.4.2 (BW-1 to BW-16). Build: the ... |
| `android-burner-records-wizard` | component | not-started | none yet | maildns-records-clients, burner-block-wizard, main-merge-android-1216, main-merge-core-1216 | AU-28, the Android Burner screens on AU-26's and AU-27's sdk: the records line on B1 and screens B21, B22, TM10 and TM11 (DESIGN-UI's rows; DESIGN.md §15.9.1), and the Block Wizard's B23-B26 with the edits to B12 and B18-B20 (entry 19's folded DESIGN-UI rows). .stack/plan/ANDROID-UI.md L24 ... |
| `android-burner-b8-fill` | component | not-started | none yet | main-merge-android-1216, main-merge-core-1216 | AU-28, B8 (still open): passkeys and the credential provider (AN-8), sign-up, and cold inline fill (AN-129, AN-130). Design: DESIGN-UI B8; entry 30's items 7-12 (SidecarAppGate, the fill window with get_login_creds; folded by lane 57's fold-entry-30-notices, else read the entry); ... |

#### Lane 64-tee-direct-payments: The TEE path carrying a call end to end, the direct-USD store and top-up job, Chutes paid in gamma first, the durable payment stop, and the overrun second pass (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/64-tee-direct-payments.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `teep-device-broker-path` | component | waiting | connect 2737b645 (+1), server 0a27ee8cf (+1), sidecar ad92cae44 (+6) | main-merge-server-1216 | AU-29, first: the TEE path end to end. Design: DESIGN-SECOND-PASS entry 10 (CO-82..85, CO-97; folded 5d52c7d81) as DESIGN-COMPUTE §4.3.1, §5.3-5.7, §6.6, §9.7, §10.10; TEE-PARTNER-HANDOFF.md rows 1 and 4 (row 3's beacon nonces landed as teep-m12b-beacon-nonces); INTEGRATION.md 11.3.30. Gap: ... |
| `teep-direct-usd-topup-job` | component | not-started | none yet | main-merge-server-1216 | AU-29's payment half. QD-1797's compute_direct_usd_account store in server (DESIGN-COMPUTE's direct-USD store tables, which lane 60's fold-compute-budget-teep writes; the §2.8 row through a metadataListAdditions entry naming QD-1797) and compute_direct_topup registered as a server taskworker job ... |
| `overrun-second-pass` | component | not-started | none yet | main-merge-server-1216, main-merge-core-1216 | AU-32. Direct-call overruns, the second pass: DESIGN-SECOND-PASS entry 16 (CO-103, CO-104, CO-106, UI-52; folded 0e5a84bd8) as DESIGN-COMPUTE §44; INTEGRATION.md 11.3.36 (OVR-1 to OVR-10; 3 partial). Build: declared_id; the per-provider admin question (compute_overrun_question; GET and POST ... |
| `chutes-gamma-first` | component | not-started | none yet | fold-28-open-reviews, teep-device-broker-path, main-merge-server-1216 | AU-30. CO-97 (2026-12-08, entry 10 amended) pays Chutes (SN64) in gamma first; the code gates every Chutes call on a prepaid USDC account (computeservice/chutes_usdc_gate.go; chutes_usdc_account.go, chutes_usdc_gate.go and chutes_usdc_store.go are the only Chutes payment path, and ... |
| `gamma-m12-15` | component | not-started | none yet | design-second-pass-fold-run, main-merge-server-1216 | AU-31, planned track gamma-m12-15 (tasks GAMMA-M12-15 and GAMMA-M12-17; .stack/plan/compute-lanes.json's entry, .stack/plan/GAMMA.md's task entries, COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", CONTRACTS.md:744). The durable payment stop: one Postgres compute_chain_stop ... |
| `gamma-m12-16` | component | not-started | none yet | gamma-m12-15, main-merge-server-1216 | AU-31, planned track gamma-m12-16 (GAMMA-M12-16, GAMMA-M12-18): nothing is signed while the stop stands (the operator's top-up, the signer, web search's payer), and the stop turning itself on at a payment nobody sent (entry 26 item 19's hourly wallet check). Read the plan with entry 28 item 12 ... |

#### Lane 65-site-cli-launch: ur.io launch work in mmm: the /cli page's claims, the header, footer and site docs, the security page and Team-launch opt-in, the Terms and BTCPAY credit copy (draft), and the outbound deck (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/65-site-cli-launch.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `urio-cli-page-claims` | component | waiting | mmm 8a51d0566 (+2) | beta-urio-burner-bot-cli-pages | AU-33. Bring ur.io's /cli page in line with DESIGN-UI's CLI page (entries 2, 5, 7, 8 and 12: UI-44, UI-46, UI-47, CO-79, CO-90; Q-UI-110; entry 24 item 9; FOCUS-SITE-HANDOFF.md:23-25). Contradiction in mmm: ur.io/astro/src/config/cli-claims.js:33-35 gives deviations a figure (figureTitle: ... |
| `urio-site-chrome` | component | waiting | mmm 177059e0d (+4) | beta-urio-burner-bot-cli-pages, tier-products-page, tier-products-stack | AU-34. Site chrome and docs (DESIGN-UI's header section; follow-on rows 11, 12, 13, 24 and 47; Next item 1): the header reads Products, Install, CLI, Burner, Bot, with Agents moved to the footer (ur.io/react/src/components/Header.jsx, and the astro island SiteHeader.jsx where the pages share ... |
| `urio-security-team-launch` | component | waiting | mmm cd67182ff (+4) | beta-urio-burner-bot-cli-pages, tier-products-page, design-second-pass-fold-run | AU-35. Launch copy and pages (UI-HANDOFF.md:59-76 and :740-757; QD-1482, QD-1498; follow-on row 48; entry 20's "Where your words go" rows). (1) ur.io/security (ur.io/astro/src/pages/security/index.astro, react/src/config/securityPage.js) gains its canary and a Create a team button, and stays ... |
| `mmm-terms-credits-copy` | special | waiting | mmm a55547c74 (+5) | design-second-pass-fold-run | AU-36. DESIGN-SECOND-PASS.md:9173, entry 23's "Other files the fold touches": mmm's Terms §16(c) (ur.io/docs/legal/terms.md) adds compute credits to what crypto buys, plus credit expiry (CO-140) and a new-terms notice; BTCPAY.md §2.3 adds compute credits to its surfaces. PRO-GRANT-CYCLE.md is ... |

#### Lane 66-web-app: ur.io/app: the apps' five sections with no phone layout, Bot and Burner beyond the beta explainer and reader, Account › Storage, the harness-run view, and the compute page (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/66-web-app.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `urio-app-five-sections` | component | not-started | none yet | beta-urio-app-mode | AU-38. DESIGN-UI.md:902 (UI-7, Q-UI-22) and follow-on rows 13, 23 and 24: ur.io/app is "the web port of the iOS app" with the iOS tab set (Connect, Account, Leaderboard, Support) and a phone bottom bar (ur.io/react/src/app/AppLayout.jsx:23-28 on 624981ebc; re-find after lane 55). The design ... |
| `urio-app-bot-burner-parity` | component | not-started | none yet | urio-app-five-sections | AU-39. Web parity for the products (DESIGN-UI's web app rows; lane 55's note "Bot isn't built in /app"): Bot in /app beyond the beta explainer (the agents' feed and strip, an agent's card T8, sessions T9, a program's page, as DESIGN-UI's web rows give them); Burner beyond the /app/burner reader ... |
| `urio-app-harness-runs` | component | not-started | none yet | urio-app-bot-burner-parity, fold-entry-29-attached | AU-39's harness-run view (QD-1655 "With the screens"; entry 28's "Recording and the web client"): ur.io's view of a harness run, tied to CO-52's screens T19-T22 (DESIGN-UI's rows; entry 29's folded text from lane 57's fold-entry-29-attached). It needs writer B's attached-sessions core (B8: ... |
| `urio-app-compute-page` | component | not-started | none yet | tier-paygo-team, urio-app-five-sections | AU-40. COMPUTE-PLANS-HANDOFF.md:52 (row 7); entry 23's T63-T68 (DESIGN-COMPUTE §48.9 once folded): pay as you go is set up only on ur.io's signed-in page (Stripe Checkout in setup mode), and the app sheets link there. Build ur.io/app's compute page: T64's "Raise your cap on the web", T65's web ... |

#### Lane 67-plans: Plans on fakes and dark: ChatGPT and Grok sign-in, plan calls and named exits (M12 to M14 plan tracks), and Google AI plans through the person's own Antigravity (11 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/67-plans.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `plan-m12-05` | component | waiting | sidecar bd3a2e5c1 (+2 WIP) | - | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m12-12` | component | not-started | none yet | main-merge-core-1216 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m12-14` | component | not-started | none yet | main-merge-core-1216 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m12-08` | component | not-started | none yet | plan-m12-03, plan-m12-12 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m12-10` | component | not-started | none yet | plan-m12-03, plan-m12-12 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m12-15` | component | not-started | none yet | plan-m12-05, plan-m12-10, main-merge-core-1216 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m12-18` | component | not-started | none yet | plan-m12-05, plan-m12-10, main-merge-core-1216 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m13-01` | component | not-started | none yet | plan-m12-14, plan-m12-15, plan-m12-08, plan-m12-10, plan-m12-12 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m13-02` | component | not-started | none yet | plan-m12-14, plan-m12-15, plan-m12-08, plan-m12-10, plan-m12-12 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `plan-m14-01` | component | not-started | none yet | plan-m12-14, plan-m12-15, plan-m12-08, plan-m12-10, plan-m12-12 | Read for each planned track: its entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief), the tasks' entries in .stack/plan/PLAN.md (Spec, Needs, Provides, Files, Build, Tests), COMPUTE-PLAN.md's "Plans, exits and the payment stop (2026-12-03)", ... |
| `gplan-antigravity-plan` | component | not-started | none yet | plan-m12-03, plan-m12-15, main-merge-core-1216 | AU-43. Google AI plans through the person's own Antigravity, run by sidecar (plan:google): DESIGN-SECOND-PASS entry 18 (CO-108, CO-109; folded 17a51bc4e) as DESIGN-COMPUTE §46; D-GPLAN-1..14, K-130, K-131; INTEGRATION.md 11.4.1 (GPLAN-1 to GPLAN-10, all waiting on the product). Build: the plan ... |

#### Lane 68-storage-net-tail: Storage and network tail: hosted storage deleted 30 days after suspension (QD-1898), C13's sidecar seal, Bridge's lan_devices from discovery, and KEYS's FS rework onto v0 deliveries (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/68-storage-net-tail.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `bridge-lan-devices-discovery` | component | not-started | sdk 807b21a0 (+2), sidecar 3bc3ac8c9 (+2) | main-merge-core-1216 | AU-46. QD-1863 (RESOLUTIONS.md's sdk-ui-bridge-lan-devices-source, option 2): join discovery's watch answers (each host's `shared` instances, as this viewer may reach them) into the Bridge List's device rows as lan_devices: [{name, address}] on hosts whose viewer runs ur daemon's discovery, and ... |
| `connect-c13-subject-seal` | component | not-started | none yet | main-merge-core-1216, main-merge-server-1216 | AU-45. C13's StoredContract seal source_subject_sidecar_held (QD-1872; .stack/questions/bridge-d-acl-27-sdk-provider-sidecar-clients.md; .stack/scratch/bridge-d-acl-27-sdk-provider/LAND-HANDOFF.md:46-48): connect's StoredContract gains field 17, set from the same ProvideRelationshipAclEnd (its ... |
| `tier-storage-suspend-delete` | component | not-started | none yet | tier-storage-plan-rules, main-merge-server-1216 | AU-44. Hosted storage after suspension: DESIGN-SECOND-PASS entry 23 §48.11 "When the balance runs out" (D-TIER-25, Q-TIER-22, CO-129; folded as DESIGN-COMPUTE §48.11), and DESIGN.md §20.7's delete row as lane 58's fold-appendix-d-second-pass writes it. (1) Land the existing work first: the track ... |

#### Lane 69-support-service: The support service, built dark: server/feedback in its own feedbackhost process and the feedback token audience, triage and `sidecarctl support`, the switch, and the components' support codes (5 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/69-support-service.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `sup-m13-07` | component | waiting | server 41464354e (+2), sidecar 74f5e3476 (+5) | main-merge-server-1216 | Read the planned track's entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief) and its tasks' entries in .stack/plan/SUP.md (Spec, Needs, Provides, Files, Build, Tests), DESIGN-COMPUTE §28 and the sections they cite, FEEDBACK-SYSTEM.md, and entry ... |
| `sup-m13-09` | component | not-started | none yet | sup-m13-07, main-merge-server-1216 | Read the planned track's entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief) and its tasks' entries in .stack/plan/SUP.md (Spec, Needs, Provides, Files, Build, Tests), DESIGN-COMPUTE §28 and the sections they cite, FEEDBACK-SYSTEM.md, and entry ... |
| `sup-m13-10` | component | not-started | none yet | sup-m13-07, sup-m13-09, main-merge-core-1216 | Read the planned track's entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief) and its tasks' entries in .stack/plan/SUP.md (Spec, Needs, Provides, Files, Build, Tests), DESIGN-COMPUTE §28 and the sections they cite, FEEDBACK-SYSTEM.md, and entry ... |
| `sup-m13-02` | component | not-started | none yet | - | Read the planned track's entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief) and its tasks' entries in .stack/plan/SUP.md (Spec, Needs, Provides, Files, Build, Tests), DESIGN-COMPUTE §28 and the sections they cite, FEEDBACK-SYSTEM.md, and entry ... |
| `sup-m13-06` | component | not-started | none yet | main-merge-core-1216 | Read the planned track's entry in /Users/builder/urnetwork-sidecar/.stack/plan/compute-lanes.json (tasks, files, after, brief) and its tasks' entries in .stack/plan/SUP.md (Spec, Needs, Provides, Files, Build, Tests), DESIGN-COMPUTE §28 and the sections they cite, FEEDBACK-SYSTEM.md, and entry ... |

#### Lane 70-install-disclosures: Install and disclosures (audit group B1: AU-51 to AU-54): FL-7's who-reads line and FL-9's training texts (version-0 gates, after entry 20's fold), INST's ur setup, harness checklist, uninstall for every harness, the uninstall scripts and ur doctor, and D-UPD-7's stable path (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/70-install-disclosures.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `fl-install-who-reads` | inventory | waiting | sidecar 5ff013b36 (+6) | design-second-pass-fold-run | AU-51 (AUDIT.md row AU-51; second-pass-b.md §3.1 items 1 and 2). Entry 20, frontier labs (CO-112, CO-115): D-FL-4 and D-FL-7 (Q-FL-2, Q-FL-5), DESIGN-COMPUTE §47.7 once folded, and DESIGN.md §16.7's install text; FRONTIER-LABS-HANDOFF.md "Build this" rows 1 and 2; FRONTIER-LABS-E2E-HANDOFF.md. ... |
| `fl-disclosure-training` | inventory | not-started | none yet | design-second-pass-fold-run | AU-52 (AUDIT.md row AU-52; second-pass-b.md §3.1 items 3 to 6). Entry 20: D-FL-6 (Q-FL-4), DESIGN-COMPUTE §47.8, §2.8 and §30.13 once folded, and §18's per-release row; FRONTIER-LABS-HANDOFF.md rows 3 to 6. FL-9 is P0 and gates version 0 at M11 and M12a. Entry 20 is not folded yet (its row in ... |
| `inst-setup-checklist` | component | not-started | none yet | - | AU-53, first part (AUDIT.md row AU-53; second-pass-a.md G-INST). Entry 8, getting started (CO-77, CO-79, CO-81; folded 77d55fefa): DESIGN-COMPUTE §38.5 to §38.12 and §38.25 steps 1 and 2; DESIGN.md §4.10, §5.8, §16.7 and §16.16 as entry 8 changed them; DESIGN-UI.md CN12 to CN14. What exists: `ur ... |
| `inst-uninstall-every-harness` | component | not-started | none yet | - | AU-53, second part. Entry 8: DESIGN-COMPUTE §38.13 (`ur uninstall`) and §38.15 (data); DESIGN-UI.md CN13 and CN14. What exists: `ur uninstall <harness>` takes out Codex's whole install only (cli/cmd_uninstall.go); `ur uninstall <h> --project` refuses "not built yet" (cmd_uninstall.go:59); ... |
| `upd-stable-path-writers` | inventory | not-started | none yet | cli-update-verify-switch, release-update-layout | AU-54 (AUDIT.md row AU-54; second-pass-b.md entry 17's D-UPD-7 row). Entry 17, Linux updates (CO-105, CO-107; folded c8f8f8efc): D-UPD-7, DESIGN-COMPUTE §45.6 and §45.13; UPDATES-HANDOFF.md row 5. Before the merge, with M6. Wait for writer A's AU-23 item `cli-update-verify-switch` (group A6; ... |
| `inst-scripts-doctor` | component | not-started | none yet | main-merge-ops-1216, release-update-layout | AU-53, third part. Entry 8: DESIGN-COMPUTE §38.14 (the uninstall script), §38.16 (`ur doctor`), §38.17 (pointing at `ur doctor`), §38.18 (the docs and ur.io) and §38.25 steps 3 and 4; with entry 17's UPD-12 (`ur doctor`'s Updates check) and D-UPD-7's fix (§45.13). What exists: nothing. No ... |

#### Lane 71-parallel-deadlines: Parallel by default and deadlines (audit group B2: AU-55 to AU-60): PAR's wait helper, Appendix K, parked calls, asking while going on, jobs, hedging and when_busy; DUE's deadline clock, two passes, first pass, Overdue, estimates, hosts and the run card (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/71-parallel-deadlines.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `par-wait-helper-parked` | inventory | not-started | none yet | main-merge-core-1216 | AU-55 (AUDIT.md row AU-55; second-pass-a.md G-PAR). Entry 1, parallel by default (CO-67, CO-68): DESIGN-COMPUTE §34.5 (waits: the wait helper, HarnessWait and Harness.Wait, and Appendix K's register in code), §34.6 (calls: parked calls with the effect check, D-PAR-2; keyed calls, D-PAR-4; early ... |
| `par-jobs-hedging-when-busy` | inventory | not-started | none yet | main-merge-core-1216 | AU-56 (AUDIT.md row AU-56). Entry 1: DESIGN-COMPUTE §34.6 (jobs, D-PAR-5: at most 8 jobs per agent and 32 agents per run), §34.8 (children's answers as messages, siblings told of each other, agent_wait's new form, queued launches; writer children on their own branches with the merged check; ... |
| `par-meter-surfaces` | component | not-started | none yet | main-merge-core-1216, main-merge-android-1216 | AU-57 (AUDIT.md row AU-57). Entry 1: DESIGN-COMPUTE §34.12 (seen, measured and taught: wait events, the meter's waits, parallel and hedges fields, the run card and the busy dot, the strong harness's paragraph and the batching reminder; the bench's wall time, critical path, waits by cause and ... |
| `due-deadline-first-pass` | inventory | not-started | none yet | main-merge-core-1216 | AU-58 (AUDIT.md row AU-58; second-pass-a.md G-DUE). Entry 3, deadlines and the critical first pass (CO-69, CO-71; folded a1f04c138): DESIGN-COMPUTE §35.5 (the deadline), §35.6 (two passes in the plan), §35.7 (the first pass, delivered early), §35.8 (the clock and steering), §35.9 (the wrap-up ... |
| `due-estimates-hosts` | inventory | not-started | none yet | main-merge-core-1216 | AU-59 (AUDIT.md row AU-59). Entry 3: DESIGN-COMPUTE §35.10 (estimates), §35.14 (every host's resources: hosts/ in the vault), §35.15 (admission by capacity, cause `host`; K-97), §35.16 (placement near the data; K-98, D-DUE-17), §35.17 (planning with capacity: the simulated schedule over the ... |
| `due-run-card-screens` | component | not-started | none yet | main-merge-core-1216, main-merge-android-1216 | AU-60 (AUDIT.md row AU-60). Entry 3: DESIGN-COMPUTE §35.21 and §35.22; DESIGN-UI.md's 16 entry-3 edits: the deadline words, the run card's due time, Extend, Stop now and first pass, and the rows on T25, T26, T29, T33 and T34. Build: the sdk's run card fields and acts (Extend, Stop now, the first ... |

#### Lane 72-open-threads: No work left behind (audit group B3: AU-61 to AU-63): the thread record and the end-of-run check, Finish and Drop on the renumbered action kind, threads_list, thread_file, /threads and reminders, sdk Threads(), the indicator, CN9 and Android T35 to T37 (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/72-open-threads.json` (3 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `thr-thread-record-end-check` | inventory | not-started | sidecar 834500201 (+6) | - | AU-61 (AUDIT.md row AU-61; second-pass-a.md G-THR). Entry 4: DESIGN-COMPUTE §36.5 (open threads: record kind 61 in the person's vault, sealed, written only by the daemon or sdk of their own devices and enclaves), §36.6 (where questions come from: ask_person's questions, the intent note's asks, a ... |
| `thr-finish-drop-threads` | inventory | not-started | none yet | fold-kind30-thread-renumber | AU-62 (AUDIT.md row AU-62). Entry 4: DESIGN-COMPUTE §36.12 (Finish, for questions and for work, in the Harness and in attached sessions; one preview and one approval, Q-THR-3; Finish all; the hook's allow; standing approvals for repositories), §36.13 (Drop: archive for 30 days, then delete, ... |
| `thr-sdk-indicator-android` | component | not-started | none yet | main-merge-core-1216, main-merge-android-1216 | AU-63 (AUDIT.md row AU-63). Entry 4: DESIGN-COMPUTE §36.11 (the indicator and the review, Q-THR-7 and Q-THR-8: always shown, age in the indicator, Needs you kept); DESIGN-UI.md's 15 entry-4 edits: T1's and CN1's indicator, CN9, T35 Left open, T36 Finish and T37 Drop. Build: sdk Threads() (list, ... |

#### Lane 73-redaction-human-input: Redaction and human-only input (audit group B4: AU-64 to AU-67): the sealed file hashes taken after redaction (a privacy fix, first), SCRUB's list, live check, ur redact and the history rewrite, HUMAN's stand-ins, dialog, ur bash and saved secrets, and their screens (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/73-redaction-human-input.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `scrub-redactor-live-check` | component | not-started | none yet | main-merge-core-1216 | AU-65, first part (AUDIT.md row AU-65; second-pass-a.md G-SCRUB). Entry 6: DESIGN-COMPUTE §37.5 (what is found: each kind, in its encoded forms too), §37.6 (the redaction list and its key), §37.7 (the first time: the run's ask as an open question, CO-75), §37.8 (what the model sees: markers; the ... |
| `scrub-history-rewrite` | inventory | not-started | none yet | main-merge-core-1216 | AU-65, second part. Entry 6: DESIGN-COMPUTE §37.9 (Redact: the rewrite of history and the vault with every holder's confirmation; each entry replaced by a kind 63 entry with markers and its old body erased, encrypted reasoning that may hold it dropped, copies pushed; record kinds 62 and 63; ... |
| `human-only-input` | inventory | not-started | none yet | main-merge-core-1216 | AU-66 (AUDIT.md row AU-66; second-pass-a.md G-HUMAN). Entry 6 (CO-76): DESIGN-COMPUTE §37.14 (human-only input: the stand-in), §37.15 (the human-only dialog, on every surface, with presence; K-100: the call parked until its request's not_after, then `declined`), §37.16 (filling, and `ur bash`: ... |
| `scrub-human-screens` | component | not-started | none yet | main-merge-android-1216 | AU-67 (AUDIT.md row AU-67). Entry 6: DESIGN-UI.md T38 to T42, CN10 and CN11 (DESIGN-UI "Next" item 13: the mocks), DESIGN-COMPUTE §37.11 (the screens: the console redraws, every device re-renders, the rest named), Settings › Privacy › Redacted, Redact on selected text in the app (§37.28 step 3), ... |

#### Lane 74-files-open-rg: Files, open and rg over EVS (audit group B5: AU-68 to AU-71): the names index, links from history to files, the turn index, find, ur find and evs_find with record.proto's fenced fields; open's card, editor, drafts and conflicts, Share and Export; rg over EVS refs with index narrowing, ur rg, evs_rg and search's regex mode; their screens (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/74-files-open-rg.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `file-names-links-find` | inventory | not-started | none yet | main-merge-core-1216 | AU-68 (AUDIT.md row AU-68; second-pass-a.md G-FILE). Entry 9: DESIGN-COMPUTE §39.5 (the names index: a names partition and the daemon's own index), §39.6 (keeping it fresh: events and rescans), §39.7 (ranking a name), §39.8 (links from session text to files), §39.9 (where links live and how they ... |
| `open-card-editor` | inventory | not-started | none yet | main-merge-core-1216 | AU-69 (AUDIT.md row AU-69; second-pass-a.md G-OPEN). Entry 9 (UI-48): DESIGN-COMPUTE §39.13 (`open`), §39.14 (the card), §39.15 (the editor; K-102: an agent's write to a file the person is editing is parked, at most 15 minutes, then `in_use`), §39.16 (saving, drafts and conflicts; K-103: a save ... |
| `rg-evs-refs-regex` | component | not-started | none yet | - | AU-70 (AUDIT.md row AU-70; second-pass-b.md G16). RG-INTENT-HANDOFF.md items 3 (EVS refs), 5 (narrowing), 6 (freshness), 7 (limits and trust), 8 (`ur rg` and MCP's `evs_rg`) and 8a (search's regex mode); DESIGN-COMPUTE §32.4 (CO-64 to CO-66, Q-RG-7), §15.1 and §15.2. What exists: rg's parser and ... |
| `file-open-screens` | component | not-started | none yet | main-merge-android-1216, main-merge-core-1216 | AU-71 (AUDIT.md row AU-71). Entry 9: DESIGN-UI.md T43 to T46 and CN15 to CN17 (DESIGN-UI "Next" item 15: the mocks), T9's search with links, DESIGN-COMPUTE §39.20 (every surface). Build: Android's T43 to T46 (a file's card, the editor, drafts and conflicts, Share and Export; navigation and ... |

#### Lane 75-harness-pig-strength: PiG dropped, strong and weak harnesses, Harness2's learnings (audit group B6: AU-72 to AU-75): drop PiG before the merge (HIMP-12 gates version 0), rename guided and lean to strong and weak with each model's strength from the bench, the weak harness's primitives and prompt budget, report_problem, and HIMP's second pass (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/75-harness-pig-strength.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `himp-drop-pig` | inventory | waiting | build c6e7b03 (+1 WIP), sdk a2ab9dab (+3), sidecar 192ead4b5 (+8) | main-merge-ops-1216 | AU-72 (AUDIT.md row AU-72, spot-checked "holds"; second-pass-b.md §3.3, which lists every place with its line). Entry 22: D-HIMP-7 and D-HIMP-20 (Q-HIMP-7, Q-HIMP-20), CO-117, HIMP-12 (INTEGRATION.md §11.4.5, P1, gating version 0 at M14); DROP-PIG-HANDOFF.md (its list of 2026-12-11 is ... |
| `hstr-strong-weak-rename` | component | not-started | none yet | main-merge-core-1216, main-merge-android-1216 | AU-73 (AUDIT.md row AU-73; second-pass-a.md G-HSTR). Entry 14 (CO-95, CO-96): DESIGN-COMPUTE §42.5 (strong and weak harnesses), §42.6 (which strength a model gets: measured by the bench by Q-AMP-1's rule as the owner set it, weak when it costs less per solved task and the bench is 90% sure it ... |
| `hstr-weak-primitives` | inventory | not-started | none yet | main-merge-core-1216, main-merge-android-1216 | AU-74 (AUDIT.md row AU-74). Entry 14: DESIGN-COMPUTE §42.7 (the weak harness's tools: one `ur` tool with its commands and the cards that show them, `bash` in an enclave, typed tools only at boundaries, never a shell on a device; `ur` keeps every approval, taint mark and stand-in rule of the tool ... |
| `himp-second-pass` | inventory | not-started | none yet | design-second-pass-fold-run, main-merge-core-1216, main-merge-android-1216 | AU-75 (AUDIT.md row AU-75; second-pass-b.md G13). Entry 22 (CO-114; D-HIMP-1 to D-HIMP-6 and D-HIMP-8 to D-HIMP-18), DESIGN-COMPUTE §31.14.1 once folded. Entry 22 is not folded yet (its row in DESIGN-SECOND-PASS.md on sidecar read "decided" on 2026-12-17). Build to its folded text once `git -C ... |

#### Lane 76-picker-amplifiers: The model picker and the amplifiers (audit group B7: AU-76 to AU-79): the bench's goodput, projected N× tags and the capability gate; the picker on every surface with ur models show and set and "Local · free"; AMPLIFIERS-HANDOFF items 4, 5, 9 to 21 and RG-INTENT-HANDOFF's remaining intent rows (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/76-picker-amplifiers.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `pick-bench-goodput-projections` | inventory | not-started | none yet | main-merge-server-1216 | AU-76 (AUDIT.md row AU-76; second-pass-a.md G-PICK). Entry 12: DESIGN-COMPUTE §40.5 (goodput, the bench's measure, and attribution), §40.6 (task types), §40.7 (combinations), §40.8 (the tag and its baseline: N× against Opus 5.5), §40.9 (the capability gate), §40.10 (projected, then measured: the ... |
| `pick-picker-surfaces` | inventory | not-started | none yet | main-merge-core-1216, main-merge-android-1216 | AU-77 (AUDIT.md row AU-77). Entry 12: DESIGN-COMPUTE §40.13 (the picker), §40.14 (defaults and memory: a pick per task type and per program; a run with none takes the free model or asks), §40.15 (the copy), §40.16 (every surface), §40.17 (who sees what: nothing about picks leaves the device), ... |
| `amp-mentor-reviewer-guards` | inventory | not-started | none yet | - | AU-78 (AUDIT.md row AU-78; second-pass-b.md G15). AMPLIFIERS-HANDOFF.md "Build this" rows 4 (loops: a note, then a reset to before the loop as a branch of the record, then a `loop` stop), 5 (a cut response's failure said; a cut final answer continued, at most twice), 9 (outcome checks by kind, ... |
| `amp-memory-attempts-intent` | component | not-started | none yet | main-merge-core-1216 | AU-79 (AUDIT.md row AU-79; second-pass-b.md G15 and G16). AMPLIFIERS-HANDOFF.md rows 13 (teacher packs and per-family prompt tuning, admission on the held-out tasks), 15 (parallel attempts in copies of the workspace, the check picking, the reviewer breaking ties, the budget's gate), 16 (rubric ... |

#### Lane 77-attached-sessions: Attached sessions (audit group B8: AU-80 to AU-84): offers, the MCP relay bound to the hook session, hello mode mcp, rule 17; harness_models and harness_run*, ur run, ContextBody 18 to 21 and harness_attached_paths.json; the Claude Code plugin, Codex, Antigravity and Grok paths, ur hook --wait, sdk HarnessRuns; the session claim and lease; FL's TEE-only floor for attached sessions (5 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/77-attached-sessions.json` (5 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `attach-offers-relay-rule17` | inventory | not-started | none yet | fold-entry-29-attached, inst-setup-checklist | AU-80 (AUDIT.md row AU-80; second-pass-c.md entries 28 and 29). Entry 29 item 5 (QD-1607, QD-1608, QD-1612: bind the MCP relay to the session its hooks report; install `ur mcp --harness <binary> --agent <name>`, the name defaulting to the binary, then the registered card name with any device ... |
| `attach-harness-run-tools` | inventory | not-started | none yet | fold-entry-29-attached, main-merge-core-1216 | AU-81 (AUDIT.md row AU-81). Entry 29 item 6 (harness_models and harness_run_wait as reads, harness_run, harness_run_steer and harness_run_stop as writes, in both Harness profiles and over MCP; a returned result untrusted; never a general inference endpoint), item 7 (QD-1611: a run uses its ... |
| `attach-plugin-delivery` | inventory | not-started | none yet | fold-entry-29-attached, fl-disclosure-training | AU-82 (AUDIT.md row AU-82). The delivery paths and their surfaces: the Claude Code plugin (the channel for push and the permission relay, sidecar's plugin, subagent models, the end-of-turn path), Codex's app-server client on the shared daemon's socket with `codex queue --resume`, Antigravity's ... |
| `dec-session-claim-lease` | inventory | not-started | none yet | design-second-pass-fold-run, main-merge-core-1216 | AU-83 (AUDIT.md row AU-83). Entry 26 item 10 (QD-1759, answered by the owner 2026-12-08; ROOT/.stack/questions/sdk-ui-plan-session-claims.md, option 1): one harness at a time runs a session's agent and claims it; the claim is a sealed record in the session's own repo, held by a lease that ends a ... |
| `fl-tee-only-attached-floor` | inventory | not-started | none yet | design-second-pass-fold-run, fl-install-who-reads, main-merge-core-1216, main-merge-android-1216 | AU-84 (AUDIT.md row AU-84; second-pass-b.md entry 20). Entry 20 (CO-112, CO-115): D-FL-1, D-FL-2, D-FL-3 and D-FL-5 (Q-FL-1 to Q-FL-3), DESIGN-COMPUTE §47 once folded; FRONTIER-LABS-HANDOFF.md's remaining "Build this" rows. Under TEE only, or a Team's floor, no run goes to the person's own ... |

#### Lane 78-reviewer-tee-cache: Independent reviewer, TEE placement and the cache's second pass (audit group B9: AU-85 to AU-87): entry 24's reviewer at delivery with kind 31's wait (closing lane 45's irev-reviewer), entry 21's two-instance draw, holders, custody, residency, sellers, floors and stream shaping, and entry 25's warm-once fan-out with longer lifetimes where they pay (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/78-reviewer-tee-cache.json` (3 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `irev-delivery-reviewer` | inventory | not-started | none yet | design-second-pass-fold-run, cache-bench-alarms, main-merge-core-1216, main-merge-android-1216 | AU-85 (AUDIT.md row AU-85; second-pass-c.md entry 24). Entry 24 (CO-132 to CO-134, UI-61; D-IREV-1 to D-IREV-12): DESIGN-COMPUTE §49.4 to §49.14 once folded; DESIGN-UI.md T69 to T71, the switches on T14, T18, T49 and T51, T28 renamed "Add a mentor", the console's rename. There is no handoff ... |
| `tee-placement-holders` | inventory | not-started | none yet | design-second-pass-fold-run, cache-affinity-pin-keys, teep-device-broker-path, main-merge-core-1216, main-merge-server-1216, main-merge-android-1216 | AU-86 (AUDIT.md row AU-86; second-pass-b.md entry 21 and §3.2). Entry 21 (CO-113, CO-116; D-TEE-1 to D-TEE-7 and D-TEE-9 to D-TEE-17): DESIGN-COMPUTE §4.3.1 and §6.6.1 once folded; DESIGN-UI.md T3, T4, T7, T18, T49, CL5 and T62. Entry 21 is not folded yet (its row in DESIGN-SECOND-PASS.md on ... |
| `cache-fanout-second-pass` | inventory | not-started | none yet | design-second-pass-fold-run, cache-affinity-pin-keys, cache-harness-affinity, cache-markers-forms, cache-write-prices, cache-price-check-dcache25, main-merge-core-1216 | AU-87 (AUDIT.md row AU-87; second-pass-c.md entry 25). Entry 25's second-pass part (DESIGN-SECOND-PASS.md:11560; K-140), DESIGN-COMPUTE §50 once folded (§50.9's "until the second pass" lines are what changes); PROMPT-CACHE-HANDOFF.md row 19. Entry 25 is not folded yet (its row in ... |

#### Lane 79-templates-import: Program templates and imports (audit group B10: AU-88 to AU-91): the manifest's template fields, .agentx install files, the gallery, preview and one approval, kind 29, ur program templates and new --template; the six templates' checks, pull requests, TT-1 to TT-12 and screens; the import program kind in its own enclave with four-phase setup, ur import and ImportFields; pull requests, updates, delisting and Featured skills (4 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/79-templates-import.json` (4 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `tmpl-manifest-gallery` | inventory | not-started | none yet | main-merge-core-1216 | AU-88 (AUDIT.md row AU-88; second-pass-a.md G-TMPL). Entry 13: DESIGN-COMPUTE §41.5 (what a template is: the manifest's template fields), §41.6 (where templates run), §41.7 (the gallery, the preview and one approval), §41.22 (versions and updates), §41.23, §41.25's decisions; Appendix D's kind ... |
| `tmpl-checks-screens` | inventory | not-started | none yet | main-merge-core-1216, main-merge-android-1216 | AU-89 (AUDIT.md row AU-89). Entry 13: DESIGN-COMPUTE §41.8 (a run: detect, check, fix, deliver), §41.9 (what the model sees), §41.10 (done is what the checks say, read from the base commit's config), §41.11 (never weakening a check: refused before the push), §41.12 (pull requests: the program's ... |
| `imp-import-enclave` | inventory | not-started | none yet | - | AU-90 (AUDIT.md row AU-90; second-pass-a.md G-IMP). Entry 15: DESIGN-COMPUTE §43.5 (what an import is: the import program kind), §43.6 (sources and formats, rows 2, 3, 6 and 7 first), §43.7 (the import's enclave), §43.8 (what an import reaches in the first version; K-121's restricted role ... |
| `imp-featured-skills` | inventory | not-started | none yet | main-merge-core-1216, main-merge-server-1216, main-merge-android-1216 | AU-91 (AUDIT.md row AU-91). Entry 15: DESIGN-COMPUTE §43.12 (repositories and pull requests; K-125's tap, kind 26), §43.14 (Featured skills), §43.15 (the featured twenty), §43.16 (updates, trust and removal; K-127's delisting warning, never for a licence change, CO-102), §43.18 (the apps), ... |

#### Lane 80-enclaves-compute-remainder: Enclaves and the compute plan's remainder (audit group B11: AU-92 to AU-96): enc-m14-24 to -26 (billable running), the agents' enclave's provisioning, image pipeline, CLI, sdk, tools and payment stop, M14's remote harnesses and their surface, programs and SSH in the enclave, CO-48's ur.io legs, and the M13 program and automatic-approval tracks no lane holds (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/80-enclaves-compute-remainder.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `enc-m14-24` | inventory | not-started | none yet | main-merge-server-1216 | AU-92 (AUDIT.md row AU-92; design-compute.md's R2-14 row). DESIGN-COMPUTE-REVIEW2.md:123 (R2-14, D-ENC-17) and COMPUTE-PLAN.md:1146: the indexer's conditions for billable running, a design the folded QD-1290, QD-1291, QD-1295, QD-1296 and QD-1298 already carry; DESIGN-COMPUTE §11 (stop, start, ... |
| `enc-m14-agents-enclave` | inventory | not-started | none yet | main-merge-core-1216, main-merge-ops-1216, gamma-m12-15 | AU-93, first part (AUDIT.md row AU-93). DESIGN-COMPUTE §11 (the agents' enclave), §10.4 and §2.6 (the payment stop), §12 (the bundled SSH's ur.io requests). Plan tracks (briefs, files and tasks in ROOT/.stack/plan/compute-lanes.json; each task's entry in .stack/plan/ENC.md, HARN.md, SSH.md, ... |
| `harn-m14-remote-harnesses` | inventory | not-started | none yet | main-merge-core-1216 | AU-94 (AUDIT.md row AU-94). DESIGN-COMPUTE §7.9 and §7.10 (remote harnesses, attaching and managing; §7.10 also holds QD-1759's claim, lane 77's dec-session-claim-lease), §7.3 and §7.8 (the private mark, crossings and the hold), §15 (the surface), §24.7 and §24.16 (continuing runs in enclaves), ... |
| `enc-m14-programs-ssh` | inventory | not-started | none yet | - | AU-93, second part. DESIGN-COMPUTE §29 (programs: the agents' enclave as a schedule's runner and a server of shares) and §12 (the attach endpoint on a person's own devices). Plan tracks (briefs, files and tasks in ROOT/.stack/plan/compute-lanes.json; each task's entry in .stack/plan/ENC.md, ... |
| `urio-legs-co48` | inventory | not-started | none yet | main-merge-server-1216 | AU-95 (AUDIT.md row AU-95). CO-48 (ur.io parity; entry 28 item 13 as entry 30 item 1 qualified it, QD-1697: the page as a full member device), DESIGN-COMPUTE §22, §23, §25.8, §13.2, §6 and §21 on ur.io's leg; .stack/briefs/compute/handoff-2026-11-25-co48-co49.md. Plan tracks (briefs, files and ... |
| `prog-safe-m13-remainder` | inventory | not-started | none yet | main-merge-server-1216, main-merge-core-1216 | AU-96 (AUDIT.md row AU-96). DESIGN-COMPUTE §29 (programs: the scheduled run, the share host at the edge and on the server) and §27 (automatic approvals), with QD-1268, QD-1347 and QD-1350; entry 1 (CO-68) changed Q-PROG-2: a scheduled run's pause is now a parked call, on lane 71's ... |

#### Lane 81-android-bot-screens: Android Bot, Account and Bridge screens (audit group B12: AU-97 to AU-102): T14 to T18 with the row's Favorite, Stop and Needs you; A5's member-bound acts and device acceptance with BR5 on SetSignIn; T25, T27 and T32 to T34; T19 to T22 on attached runs; T28 to T31 on the amplifiers; T60, T7's open-question card, T61 and A6 (6 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/81-android-bot-screens.json` (6 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `android-bot-programs-t14-t18` | component | not-started | none yet | main-merge-android-1216 | AU-97, first part (AUDIT.md row AU-97; design-ui.md). ANDROID-UI.md L21 android-ui-programs (landed: T13's list over Programs().List, Subscribe and the row's status; android cffc9bc17): still open are T14 to T18 (opening a program, export, share, import, schedule), the row's acts (Favorite, ... |
| `android-connected-apps-a5-br5` | component | not-started | none yet | main-merge-android-1216 | AU-97, second part. ANDROID-UI.md L23 android-ui-connected-apps (landed: the read-only A5 slice, android 50b88734, localizations a4938344): still open are A5's member-bound acts (AN-90), BR5 (the sign-in screen) and device acceptance; DESIGN-UI.md A5 and BR5 (UI-23); TLS-SIGNIN.md's BR5 rows; ... |
| `android-plan-questions-t25-t34` | inventory | not-started | none yet | main-merge-android-1216 | AU-99 and AU-101 (AUDIT.md rows AU-99 and AU-101). DESIGN-UI.md T25 and T27, with T26 in part (UI-27: the program plan screens), and T32 to T34 (CO-65's screens; RG-INTENT-HANDOFF.md item 17), with the rows entries 1, 3 and 14 added to T25, T26, T32, T33 and T34 (lanes 71 and 75 leave them in ... |
| `android-harness-runs-t19-t22` | inventory | not-started | none yet | main-merge-android-1216, attach-harness-run-tools | AU-98 (AUDIT.md row AU-98). DESIGN-UI.md T19 to T22 (CO-52: the harness-run screens: sending a run to an attached session, its card, steer and stop, the answer relay), with the rows entries 1 and 3 added to T19 (lane 71's FROM-*.md files here). Build T19 to T22 over sdk HarnessRuns, which lane ... |
| `android-amplifiers-t28-t31` | inventory | not-started | none yet | main-merge-android-1216, amp-mentor-reviewer-guards, amp-memory-attempts-intent | AU-100 (AUDIT.md row AU-100). DESIGN-UI.md T28 to T31 (UI-29 to UI-31: the amplifier screens; Q-UI-107; AMPLIFIERS-HANDOFF.md's "Read first" item 5: the copy there is the owner's direction), with entry 24's rename of T28 to "Add a mentor" (lane 78's irev-delivery-reviewer) and T29's entry-3 row. ... |
| `android-overrun-gplan-t60-t61` | inventory | not-started | none yet | main-merge-android-1216, overrun-second-pass, gplan-antigravity-plan | AU-102 (AUDIT.md row AU-102). DESIGN-UI.md T60 (the overrun alerts; entry 16, DESIGN-COMPUTE §44), T7's open-question card, T61 and A6 (Google AI plans; entry 18, §46; INTEGRATION.md §11.4.1). Wait for writer A's AU-32 item `overrun-second-pass` (group A8; wait with ... |

#### Lane 82-desktop-menus: Linux desktop menu (audit group B13: AU-103 to AU-105): D2's paired mark, Pair a device… and the sync rows; D3 Listeners and D4 Programs; D1's Left open row (3 open)

Lane file: `.stack/scratch/lanes/fm1/lanes/82-desktop-menus.json` (3 items in all).

| Track | Kind | Status | Work already on its branch: repo, head, commits ahead of sidecar | Needs landed first | Lane note, cut (the lane file has it whole) |
|---|---|---|---|---|---|
| `linux-tray-paired-sync` | inventory | not-started | none yet | main-merge-desktop-1216, main-merge-core-1216 | AU-103 (AUDIT.md row AU-103; design-ui.md's desktop rows). DESIGN-UI.md D2 (on a Community network with no store indexer, a device this one is paired with reads `<name> — <platform> · paired`, and the list ends with one item, Pair a device…, which opens the app at ST18; the pairing is confirmed ... |
| `linux-tray-listeners-programs` | inventory | not-started | none yet | main-merge-desktop-1216 | AU-104 (AUDIT.md row AU-104). DESIGN-UI.md D3 (Listeners: Account › Bridge's entries grouped by device as BR1 groups them, each `ip:port (description)`, a tls entry's name and port or a sock entry's socket name, badges as suffixes, a paired device's entries with its island's badges, a device ... |
| `linux-tray-left-open` | inventory | not-started | none yet | main-merge-desktop-1216, thr-sdk-indicator-android | AU-105 (AUDIT.md row AU-105). DESIGN-UI.md D1's Left open row: the open-threads indicator's words, which opens the app at T35 (UI-45; DESIGN-COMPUTE §36.11, entry 4). Wait for lane 72's thr-sdk-indicator-android, which adds sdk Threads() and the indicator's words. Then add the row to the sdk's ... |

## 14. Where to find things

| What | Where |
|---|---|
| This handoff | `ROOT/sidecar/FINALIZE2.md` |
| The rulebook for an item | `ROOT/.stack/scratch/lanes/fm1/LANES.md`, then `ROOT/.stack/BRIEF.md` |
| The orchestrator's log | `ROOT/.stack/scratch/lanes/fm1/RUNS.md` |
| The previous handoffs | `ROOT/sidecar/FINAL-MERGE1.md` (2026-12-14), `HANDOFF12.md`, `HANDOFF5.md` |
| The design | `ROOT/sidecar/DESIGN.md`, `DESIGN-COMPUTE.md`, `DESIGN-UI.md`, `DESIGN-SECOND-PASS.md`, `DESIGN-DETAILS.md`, `DESIGN-AMENDMENTS.md` |
| The integration test targets | `ROOT/sidecar/INTEGRATION.md` (another developer runs the e2e tests from it) |
| The amendments audit (lanes 57-82, owner items) | `ROOT/.stack/scratch/amendments-audit-1217/AUDIT.md` |
| The beta handoff (lanes 53-56) | `ROOT/.stack/scratch/beta-1216/`, `mmm/design/sidecar-beta/HANDOFF.md` |
| The branch audit (reusable unmerged work) | `ROOT/.stack/scratch/lanes/fm1/branch-audit/AUDIT.md` |
| The evidence deleted on 12-14, and what replaces it | `ROOT/.stack/scratch/lanes/fm1/LOSS-2026-12-14.md` |
| The SPLIT1 handoff (restored from git) | `/Volumes/Extend/urnetwork-sidecar/split1-handoff-6c89528b/handoff/split1-companions` |
| Workflow scripts | `ROOT/.stack/scratch/lanes/fm1/workflows/` |
| Progress, launch args, questions | `ROOT/.stack/scratch/lanes/fm1/board-progress --bar`, `board-progress --codex`, `unrecorded-questions` |

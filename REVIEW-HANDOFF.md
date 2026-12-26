# Sidecar: implementation review handoff

## Current review targets for FINAL-MERGE1

The November assessment below describes the original draft. Review the local `sidecar` branches together. The
[delivery record](FINALIZE3.md) identifies the new work and remaining holds. Use the [integration targets](INTEGRATION.md#final-merge1-integration-targets)
for the changed entry points and the [execution guide](handoff/fm1/README.md) to check the evidence.

For each change, follow the caller through the SDK or CLI to the device, broker and durable state. Check what a
second device, a retry and an older client observe. A successful synthetic test covers its fixture only. Keep
release, account, provider, legal and hardware evidence separate.

### Source acceptance and the integration handoff

The December 21 source roster records 474 accepted members, zero pending or unreconciled entries, and one owner-deferred board track. QD-2260 waives remaining runtime waiting for this source/merge handoff. Previously observed failures, expected refusals, unrun checks and external holds retain their actual status. The successor developer owns the outstanding runtime and broader integration tests in [INTEGRATION.md](INTEGRATION.md#integration-work-handed-to-the-next-developer). Source acceptance and Git publication leave those qualification duties open.

Review the new corrections against their preserved actual evidence.

- For session claims and orderly shutdown, check ownership at claim, release, retry and each shutdown wait. Preserve the observed stale-claim and wait-registration failures and their scoped corrected controls.
- For public SDK factory cleanup, check that the device completes any pending generation clear before a successful join returns. A delayed load must leave the next owner’s snapshot intact without a second write. Preserve the original failure and corrected barrier witnesses in both profiles.
- For Page Worker fixture inventory, the Android owner-payout scanner and Burner clipboard wiring, inspect the original errors, targeted fixture corrections and actual receiving source. Keep current native Android packaging, prior JVM results and real connected-device/distribution evidence distinct.
- For service retention, W216 corrects a test declaration. The original D2 plain and hooks failures remain actual red results. The three direct corrected model tests are unissued and assigned to the integration successor. Keep actual registry setup errors and all original successful service cells in the record.
- For operational checks, QD-2259 permits independently isolated trials and groups to overlap without routine admission review or numerical test quotas. Preserve actual shared fixture ownership, stateful order and physical safeguards. The W214 prompt cut and W215 numeric/private heavy wrapper installation passed independent actual postflight. QD-2260 applies to this source closeout, with the remaining runtime assigned to the successor. It changes no observed result.

The original review targets below remain the behavioral review agenda. Check hardware, privacy, provider, legal, signing and deployment requirements within their actual authorized scope.

1. **Payments.** Trace a compute credit purchase from the approved broker top-up to a single ledger posting.
   Repeat with another network, a used approval and a retired renewal request. Confirm that device credentials
   cannot use the general payment routes. Check the released native compatibility adapters separately from
   the generated API surface.
2. **Beta access.** Follow a join racing an operator preview. A waitlisted account keeps its place. A manual
   admission has its own count. Check a paused program and a full cohort before testing the readout deadline.
3. **Work and disclosure.** Reconcile the CLI, Worker and mobile choices with the SDK snapshots and the
   enrolled device's current policy. Check withdrawal between preview and use, a change of identity and
   cancellation during a retry. Compare the visible receipt with the state committed on the device.
4. **Imported programs.** Verify the installation receipt on the originating enrolled host. A second device
   may see the signed reference without gaining the ability to run it, approve charges or raise the budget.
   Test a stale review after a new installation, a changed limit and a month boundary.
5. **Calendar and search.** Inspect the journal sequence used for each calendar card after a paused write.
   Exercise a shared search before the reader creates a personal vault. Verify that the indexer's receipt
   belongs to the reader and that revoking the share terminates the existing cursor.
6. **Dispatch and retry.** Check that the MCP catalog offers one `enclave_exec` registration. Reject
   ambiguous selectors before dispatch. Confirm that a failed continuation or uncertain delivery to an
   attached client cannot silently send a second request. Review the selected model after reconnect.
7. **Enclave accounting.** Match the accepted offer and interval boundaries to the durable receipt.
   Race a delayed keeper against suspension and a second owner. Follow held funds through dispatch,
   release and replay. Check the signed history before reopening a lost session.
8. **Pairing and readers.** Distinguish an explicit unpairing from a lost device. Require the same
   member and key and both fresh confirmations. Try duplicate JSON fields at several depths, including
   escaped spellings of the same key. Check that the reader rejects the answer before returning any data.
9. **Thread permissions.** Check all 25 method names against their network and confirmation requirements.
   Verify that each thread operation rejects calls from an agent before looking up a Harness. Check the
   four confirmation paths separately from personal reads and the network's device selection.
10. **Mail records.** Trace the authoritative answer and cache grace period through both private resolvers.
    Keep operator page timing distinct from user prompts. Test cancellation, recovery and two concurrent
    affected names. Check that a copied resolver observation cannot corroborate itself.
11. **Forwarding.** Review QD-2234 against the generated file list for each extension. Prove native cloud
    recovery and an absent forwarding hook. Confirm that a user cannot act through the forwarding role.
    Check Harness and MCP archive protections on both sides of the directory boundary.
12. **Mail history.** Follow a failure and recovery through the pending migration, server, enrolled client
    and Android display. Compare the current member and admin projections after a role change. Check
    stale, duplicate and corrected observations independently from a recorded repair.
13. **DMARC review.** Follow QD-2244 and QD-2245 from authenticated report intake to the Android
    clipboard. Match an aggregate to its sealed home before trusting any sender. Verify uninterrupted
    ownership and intake coverage across the entire review window. Try an incomplete first day and a
    changed device. Approval permits one copy. Keep rollout disabled until the operator supplies evidence.
14. **Hosted reads.** Verify that the relay reads the compiled policy for the signed base. Exercise the
    temporary absence of local details with the existing ACL follower test. Recheck the denial after
    revocation and reconnect.
15. **SSH and program access.** Compare measured guest evidence, fresh challenges and the active
    enrollment for both hosting modes. Try a missing guest and stale evidence. Keep the device attach
    path restricted to the enrolled peer and the approved command.
16. **Mobile bindings.** Inspect the source marker on `DeviceHarnessRouteArgs` and the omission records
    on the generated SDK class. Check the exact field names and Go type against QD-2246. Reject a
    neighboring omission and an unexpected accessor. Preserve the QD-1757 setter checks.
17. **Terminal selection.** Compare tool output and prompt typography with selection off and on. Check
    the existing captures and confirm redaction handles only the selected range without a clipboard copy.
18. **Release checks.** Confirm a detached installation with unchanged coordinates and content works.
    Change the approved content and verify refusal before the approval callback. Exercise the reviewer
    method without a person and verify it returns `ErrHarnessReviewPersonOnly`. For MCP Spend, compare
    concurrent results and withdraw authority after transport. Check both representations of the response.
19. **Catalog disclosure.** Pair the daemon and CLI in a fresh private directory. Check the AP holder line
    before the signed disclosure and its absence on Direct. Withdraw a model and check both views again.
20. **Site layout.** Inspect OAuth grant types and long descriptions at phone and desktop widths in all six
    locales. On Products, resize the stack and check connector positions, motion preferences, focus and
    input responsiveness on a slow phone.
21. **Rechecking admission.** Race a duplicate request with the last guest admission check. Confirm
    denial prevents delivery and acknowledgment. Retry with the original bytes, then change the bundle and verify refusal.
22. **Platform readers.** Compare action numbers across the record, wire schema and generated design.
    Verify that 31 means `delivery_review` and 32 means `threads_finish`. Try a duplicate number
    and a skipped number. Check that the reference to §29.13 names the compute design explicitly.
    When a program requires a reviewer and none is assigned, check that the page shows the refusal
    before requesting a worker. Have the Android editor read back both the prior and requested
    deadlines, including an explicit false value.
23. **Guarded actions.** Inspect the untrusted-target warning on an approval card and confirm field 70 stays
    unchanged. When creating a cloud, check that the app asks for provider disclosure first,
    then waits for another eligible device's approval. Confirm that guest verification still rejects bad evidence after approval.
24. **Resource limits.** Compare slow transfers with an otherwise identical job on a faster volume.
    Separate the expected wait for bandwidth from the third copy's need for additional space.
25. **Enrollment and custody.** Check that the issuing network owns the approved indexer and
    the one-use invite carries the two tags for that enclave. Keep the invalid evidence, cleanup
    and custody refusal cases together with the positive guest cases.
26. **Android plan rendering.** Verify an incoming plan update reaches the request queue before
    the fixture answers it. Select a different step and check the old content disappears. Confirm
    the plan can be withdrawn and that Play screenshot setup uses the same app gate and host.
27. **Copying commands.** On a 320-pixel phone, compare the API index with an operation description
    and its sample. Text should wrap inside the card. Copy the command and compare the two original
    lines, including the long option name and line continuation. Compare the mobile examples at
    27 columns on the index and 21 on operation cards. Inspect the placeholders, status links and
    response details on every language version.
28. **Agent budgets.** Check that waking the parent after a child completes releases all reservations.
    Verify the displayed remaining budget against the billed amount. Check that a remote single-worker
    launch and a scheduled run each use the review policy chosen by the member.
29. **Signed session history.** Reopen a two-turn session and compare the original signed prefix.
    Each deadline and answer must refer to the same user entry. Check the deadline revision and
    the first prompt's redaction before truncating the name for display.
30. **Optional host search.** Check startup without a search signer in both host configurations.
    The search signer lookup should occur once. Enclave installation should still follow the host setting.
31. **Verification after a pause.** Compare pending board entries and supplemental receipts with
    their frozen sources and active jobs. Resume missing checks with their assigned owners.
    Compare both workflow aliases. Leave active jobs alone. Check that unchanged receipts trigger
    no new launch, released checks run once and persistent holds identify the owner, evidence and
    next event. Match partial deliveries to the original batch and ordered receipts. Check the
    evidence of command exit and the independent verdict for each direct landing under QD-2250.
32. **Program exports.** Check redacted connection strings and URLs with a literal marker nearby.
    Confirm the review counts each removal once, a second review leaves the output unchanged
    and either scan can block release. Keep synthetic samples separate from member data.
33. **Native folder events.** Check the macOS CLI with cgo enabled and disabled. Watch before scanning,
    verify the saved cursor belongs to this volume history and rescan if events were lost. Wait for pending
    callbacks before releasing the stream.
34. **Concurrent waits.** Deliver a terminal provider event while a second call remains open. Confirm each
    call closes its own wait. On a pairing restart, check each new engine has entered its retry loop before
    advancing the clock. A disk timer at the same deadline must leave the hand-off counts unchanged.
35. **Products layout.** Compare stage height, connector placement and focus on desktop and phone screens.
    Measure each temporary pose during resize and verify the resulting view after the final placement.
    Repeat with delayed fonts, reduced motion and the original slow-phone performance budget.
36. **Public and member pages.** Check Burner and Bot in each language. Follow the public links while
    signed out. Verify each member route uses the matching beta section and redirects to the app
    home page when the beta is hidden. Check the reader separately.
37. **SDK timing.** Retire a connection during refusal and follow the device through the hold and retry.
    With a crash report pending, also exercise sign-in while the credential poll is waiting.
38. **Recovery after submission.** In a private queue, interrupt a reply after publishing a handoff with
    revisions. Repeat it with the same revisions. Verify a single entry, unchanged order and a matching
    status. Try a different revision and check that the original claim survives.
39. **Folder replay.** Change a file between app launches on the same volume, then try a changed
    volume identity. Check replay on the original volume and a fresh scan after continuity is lost.
40. **Android program reports and indexers.** Inspect the dependencies in a verified read-only report.
    Check a running indexer with no new offers and compare the price warning when choosing a new seller.
41. **Discovery after a watch failure.** Exercise upkeep and retry timers with the same deadline.
    Check the advertised service remains visible up to the host loss timeout and then disappears.
42. **Older bookmarks.** Check that desktop leaderboard links open the matching Account section.
    At 780 CSS pixels and below, the store page must preserve the requested path and query.
    Check both store links and the original performance limits.
43. **OAuth deadlines.** Compare a reply just inside the configured bound with a late 401. The
    first keeps its status and ID. The second must leave the write uncertain without sending again.
    Check that caller cancellation during the body read takes precedence over a simultaneous timeout.
44. **Team access.** Hold the API lock during a member read, then release it and repeat on the wrong
    network. Verify both refusals leave the sign-in and target intact without issuing a request.
45. **Child replies.** Start both children before releasing either response. Match each answer to its
    own run and verify the parent receives both.
46. **Recovery output.** Use synthetic recovery words distinct from the CLI status text. Verify
    the binding and check that standard output reveals none of the chosen words.
47. **Device replacement.** Refuse a confidential replacement requesting persistent disk. The pin
    must stay unchanged. Then admit the same identity as an ordinary tagged device. Confirm the
    pin advances, the admitted key matches and the capabilities are zero. Keep the original Store.

The delivery queue can advance while checks run. A landing receipt proves local ancestry. Acceptance also
requires matching inputs, both applicable profiles, the named checks and a reviewed result. Keep failures and
their corrections together. Recheck affected descendants when a fix changes their inputs.

## Original handoff

*2026-11-21, 17:53 (UTC−6), updated as the draft ended; first written 2026-11-20 at 13:40. From the build to the peer
reviewer.*

[HANDOFF.md](HANDOFF.md) handed the design to the implementation team. This document hands the implementation to
its reviewers. It summarizes:

- what was built and where it lives;
- how it was built and checked;
- what is known to be missing;
- where a reviewer's time is best spent.

The draft has ended, and the numbers below were true at this update.

## Contents

1. [The short version](#1-the-short-version)
2. [Repos and branches](#2-repos-and-branches)
3. [The sidecar module](#3-the-sidecar-module)
4. [The server side](#4-the-server-side)
5. [How the work was built and recorded](#5-how-the-work-was-built-and-recorded)
6. [Testing: tiers, commands and rules](#6-testing-tiers-commands-and-rules)
7. [Known gaps: the review's agenda](#7-known-gaps-the-reviews-agenda)
8. [A suggested review order](#8-a-suggested-review-order)
9. [Before anything deploys](#9-before-anything-deploys)
10. [What happens next](#10-what-happens-next)

## 1. The short version

- **What this is.** It is a draft of DESIGN.md's milestones M0 to M10. That is the end-to-end encrypted substrate under
  the sidecar product and burner email, built on the `sidecar` branch of each repo it touches. The owner set the run's shape on
  2026-11-07: draft the whole surface first, then a review phase for integration tests and debugging, then app UI.
  This document opens the review phase.
- **What "drafted" means.** For each piece of work:
  1. An agent built the track from its brief and wrote its tests.
  2. The track landed through `track-land` once it compiled and its tests and `landcheck` passed: the sidecar module,
     plain and under `sidecar_testhooks`, plus the packages it touched in other repos.
  3. After it landed, `tip-check` reran the module's whole check at each new sidecar tip (section 6).

  The build ran second-agent reviews only on 2026-11-06 and 2026-11-07, for about 50 early tracks, most of M0's
  bootstrap, before the owner switched the run to drafting. Every build track since then, roughly 700, is its author's
  work alone; no reviewer read it before it landed. Treat every claim in a commit message or a track report as the
  author's claim.
- **One peer review so far.** A reviewer read the draft on 2026-11-20 with this document's first version and wrote
  `REVIEW.md` in the build's sidecar checkout. It is not committed, so ask for a copy. It found release blockers at the
  entry points: the first owner's flow could not publish its initial config from the stock daemon and API, and evs,
  scoped service tokens, socket publication and SMTP had entry-point gaps of their own. A separate session, not the
  build's, then fixed its findings as `review-fix-*` tracks. They landed on sidecar from the evening of 2026-11-20 into
  2026-11-21, and in server, sdk, connect, build, warp, xops and mmm too. The owner closed that review on 2026-11-21
  with its changes merged. Their commit messages are their record. Four questions it left open were then decided as
  QD-1162 to QD-1165 (owner decisions 677 to 680) and built by the build's tracks. Section 7 says which of the first
  version's gaps that work closed.
- **How much.** The plan has 923 tasks across 24 areas:

  | State | Tasks |
  |---|---|
  | Done | 18 |
  | Drafted | 897 |
  | Landed with an item still open | 3 |
  | Held by a decision deferred to Later | 5 |
  | Running | 0 |
  | Stuck | 0 |

  M0 to M3, M5 and M7 to M9 are complete. M4 is at 60 of 61, M6 at 103 of 105 and M10 at 132 of 134. The five
  missing tasks are the held ones: QD-1038's two (PROTO-M10-05, QUOTA-M10-02), QD-1032's (TEST-M6-03), QD-047's
  (EVSB-M6-01) and owner decision 279's (MCP-M4-03).
- **What landed since the first version.** The build's last tracks, among them:
  - `mcp-m7-01`, for MCP's mail tools and format-2 evs tools (MCP-M7-01, MCP-M9-01 and MCP-M10-01);
  - `fault-clause-registry` (QD-1084) and `fault-package-run-time`, which sends the fault rows' runs to child
    processes;
  - the erased-version readers (QD-1145, QD-1156 and QD-1157);
  - erasure completion (QD-1137, QD-1158, QD-1160, QD-1161 and QD-1166 to QD-1169);
  - darwin's ICMP echo identifiers (QD-1159);
  - three sdk tests that had gone red unseen (`sdk-root-tests-red`).
- **Health.** `tip-check` (section 6) was green at sidecar `515c42f9`. The `sidecar` branches were last pushed to
  origin at sidecar `515c42f9`. `main` is untouched in every repo, and nothing is deployed.
- **Decisions.**
  - Owner decisions run to 684.
  - The build's question ledger runs to QD-1169.
  - Since 2026-11-16 the owner's standing instruction has been to accept each question's recommended option. So most
    late QDs were answered that way, recorded, and turned into fix tracks.
  - The final design sweep (`dr9-final-sweep`, then `dr10-late-fold` to `dr13-late-fold`, all 2026-11-21) folded
    every decision through QD-1169 into DESIGN.md, DESIGN-DETAILS.md and RECORD.md. Two wait: QD-024 for the
    owner's `design/UI.md`, and QD-1086 for KEYS's review-phase rework.
  - [DESIGN-AMENDMENTS.md](DESIGN-AMENDMENTS.md) holds decisions that [DESIGN.md](DESIGN.md) does not have yet, and
    [DESIGN-DEFER.md](DESIGN-DEFER.md) holds what was put off.
- **Where to start.** Read `REVIEW.md` if you can get a copy, then section 7: the review fixes closed much of the
  first version's largest gap, host composition, and what is left is listed there. Then follow section 8's order.

## 2. Repos and branches

Each repo below has a `sidecar` branch. The counts are commits without merges since the branch left `main` (or the
fork's default branch), and the size of the diff.

| Repo | Commits | Diff | What is there |
|---|---:|---|---|
| sidecar | 3,326 | 6,732 files, +1.81M / −8.9k | The new module: the core, the `ur` CLI, MCP, the service engines, the test worlds and the design sources. The size includes vendored `third_party/` and generated protobuf code. |
| server | 987 | 1,567 files, +414.7k / −1.3k | The service blocks and their hosts, team and ACL state, mail, dns, abuse, quota, `sidecarctl`, the gate tool and the T3 tests (section 4). |
| sdk | 186 | 242 files, +85.8k / −10.6k | `sdk/sidecar.go` and the app-facing bindings (mail, directory, search, state events). |
| connect | 177 | 125 files, +41.6k / −11.9k | The default-off connect changes (the C-numbered list in §4.18), and the API spec `api/bringyour.yml`. |
| warp | 73 | 82 files, +25.4k / −924 | `services/sidecar-blocks/` fragments, the lb's `internal_routes`, warpctl. |
| minio (fork) | 47 | 92 files, +18.7k / −273 | The `urnetwork/minio` fork's changes for evs's storage. |
| xops | 61 | 118 files, +13.2k / −260 | Ansible plays: the edges play, the dbs play (PgBouncer entries, HBA rules, slot budget) and the Redis backup filter. |
| build | 51 | 93 files, +10.3k / −107 | Release Makefiles and the pending-tag guard. |
| mmm | 31 | 114 files, +10k / −93 | ur.io's `install.sh` and its OAuth consent page for `ur login`. |
| operator-core | 9 | 38 files, +4.5k | The host contract (owner decision 251): package `operator`'s `Env`, its global env (QD-1027), and the quota refusal and limits types. |
| config, sn, tests | 29, 14, 5 | small | Settings, the sn changes and test fixtures. |
| glog, userwireguard, proxy | 1 each | one line | The Go 1.27.4 line (QD-674). |

DESIGN.md is generated from `sidecar/design/source/`: its 23 section files, and the owner's record of decisions 1 to 684
(`owner/DECISIONS.md`). Code conventions are in [CODESTYLE.md](CODESTYLE.md).

## 3. The sidecar module

HANDOFF.md's [section 3](HANDOFF.md#3-the-system-on-one-page) still describes the system accurately: trust
boundaries, the device and server pictures, the six planes and the thirteen flows. This is the code's map onto it.

| Path | What it holds |
|---|---|
| root package `sidecar` | The `sidecar.Sidecar` core and every client side, by file prefix: `evs_*` (push, read and the verifying reader, erase, export, drops, holds, the index store); `gkm_*` (groups, rotation, re-form, recovery, sync); `acl_*` (policy, compile, evaluation, seats, suspension); `mail_*` and `smtp_*` (receiver, sender, outbox, erasure, DKIM keys); `search_*` (engine, remote serve and ask, index writer); `directory_*` (cards, runs, workers, erasure, revocation); `record_*` (the sidecar product's record writer and erasure); `daemon_*`, `config_*`, `bridge_*`, `tls_*` and the settings objects. |
| `cli/` | The `ur` CLI: `ur daemon`, `ur mcp`, `ur hook`, `ur admin ...`, `ur evs ...` and the rest. `cli/UI.md` records the interim spellings, which the owner's `design/UI.md` will replace (QD-024). |
| `mcp/` | §16's MCP server inside `ur daemon`. |
| `protocol/` | The wire and file formats (`evs.proto`, `record.proto`, `directory.proto`, `bridge/auth.proto` and others), their generated code, and `EVS-FORMAT.md` and `MAIL-FORMAT.md`. |
| `evsservice/` | evs's engine: the push and commit path and its fence, slots, drops and the drop table, holds at the DELETE, the purge, reseed and the budget. |
| `gkmservice/` | gkm's service: generations and claims, re-form, and the reconciler. |
| `socketsservice/`, `dnsservice/`, `certsservice/`, `tlsedgeservice/`, `smtpedgeservice/`, `mxedgeservice/`, `pushservice/` | The service engines that server's blocks host. |
| `smtpproof/` | Outbound mail's proof, which smtpedge verifies before forwarding records. `SPEC.md` is its specification. |
| `device/` | The device abstractions of §18.6, for the apps' sidecar and forwarding roles. |
| `mlsinterop/` | The MLS subset's interop. It is dark: QD-1040 set MLS aside for Later, and v0 uses KeyDelivery wraps. |
| `check/` | Repo-wide checks: format fences, `metadata_list.yml`'s rows, and the forwarding legs' closure with its reviewed seams (`legs_closure_test.go`). |
| `sidecartest/` | The T2 worlds and fakes. `fault/` holds the FS schedules, the FI invariants and each gate's sweep (`gate_*.go`). `model/` holds the TLA+ specs (`EvsCommit.tla`, `IndexRollup.tla`) and their runner. Also `bench/`, the leak leg and the cross-slot suites. |
| `metadata_list.yml` | §2.8's list of every value any server sees, with its ttl. It is the product's promise; `check/` holds code to it. |

Three things recur across the module:

- **The one rule.** Servers see only ciphertext and the header values the metadata list names (§2.4, §2.5, I-4).
- **Settings objects.** Every limit is meant to be a field with its default (QD-702). Drafted code still has
  constants, and QD-706's sweep is owed.
- **Build tags.**

  | Tag | What it selects |
  |---|---|
  | `sidecar_testhooks` | Barriers and test seams. |
  | `sidecar_check` | The check/ package's checks. |
  | `sidecar_leaktest` | The leak leg's canaries. |
  | `sidecar_localstack` | T3 convention tests. |
  | `sidecar_http` | The js/wasm page Worker leg. |
  | `ios_extension` | The forwarding leg. |

## 4. The server side

| Path in server | What it holds |
|---|---|
| `cli/evs`, `cli/gkm`, `cli/sockets`, `cli/dns`, `cli/dnsedge`, `cli/tlsedge`, `cli/smtpedge`, `cli/mxedge`, `cli/mxedge-platform`, `cli/mcp` | One binary per block. Each reads its service URLs from `UR_API_URL` and `UR_SOCKETS_URL` (QD-1140), and its internal-gate bearer from its scoped vault. |
| `evshost/`, `dnshost/`, `mxedgehost/`, `quotahost/`, `sidecarhost/` | The hosts that wrap the sidecar module's engines for the blocks. |
| `sidecarctl/` | The one operations CLI (QD-750), for example `sidecarctl internal bearer-keygen` and `sidecarctl abuse mailbox-keygen`. |
| `sidecarrestore/` | The restore steps (FS-42). |
| `sidecart3/` and the `*_t3_test.go` files | T3 tests on the private local stack. |
| `local/sidecar-gate/` | The gate tool. `gates.yml` is generated from sidecartest's gate sweeps and covers G0, M0-in to M10, `held`, `every` and `next`. `ops-matrix.yml` is §19's matrix. |
| `local/sidecar-migrations/` | The sidecar migration groups, kept pending under `sidecar_pending` until their gate registers them (D-OPS-6). |
| `model/` | Team, ACL, mail, dns, abuse, quota and directory state, among others. |
| `api/` | api's routes. Every route has an access class in `route_authz.go`. |
| `db/roles/` | The edges' restricted Postgres roles, held to the code by `db_edge_roles_test.go`. |

## 5. How the work was built and recorded

- **Lanes and tracks.** The plan lives in the build workspace's `.stack/plan/`, one file per area (ABUSE, ACL, BRIDGE
  and so on). Work ran in five lanes. Each lane ran tracks in order, and a validator kept two lanes from holding the
  same file at once. A track is one brief's work over one or more repos. Its worktrees are under `.tracks/<track>/`.
  The review-fix session's worktrees are there too, as `.tracks/review-fix-*`.
- **Questions.** An agent that met a choice the design left open stopped and wrote a question, with options and a
  recommendation (`.stack/questions/`). Each answer has a QD number in `.stack/decisions/` (`LEDGER.json`,
  `RESOLUTIONS.md`), and is written back into its question file. Answers that needed code became fix tracks. Design
  text goes into DESIGN.md through design-records tracks.
- **The trail behind a line of code.**
  - Commit messages are long. They name the task (for example `EVS2-M10-31`) and the decisions (QD-n, owner decision
    n) they implement, so `git log -S` and `git blame` usually find the reason.
  - `.stack/state/drafted.txt` holds 998 entries, one per drafted task, each saying what landed and what was put
    off. 749 of them name review-phase work.
  - `.stack/state/review-phase-work.md` holds the owner decisions that place work in the review phase, and the open
    items from each recent track's report.
  - `.stack/state/final-design-sweep.md` holds what the final sweep folded and left, the owner's steps before deploy,
    and the handoff's test notes.

  `.stack` is the build's local workspace, not a repo, so it is not on origin. Ask for a copy if you review from
  origin.
- **Commit rules.** Merge, never rebase. No AI attribution in any commit. Pushes go only to `sidecar` branches, at
  checkpoints. The build's orchestrator made them, and since 2026-11-21 the review-fix session has made them too.

## 6. Testing: tiers, commands and rules

**Tiers** (§22):

| Tier | What it is | Coverage |
|---|---|---|
| T2 | In-process worlds over fakes (`sidecartest`) | Most evidence |
| T3 | The private local stack: Postgres, Redis, MinIO file clusters (`server/sidecart3`, `sidecar-t3.sh`) | Part of the evidence |
| T4 | Physical device cells | Not run |
| T5, T6 | Load and production-like runs | Not run |

**Commands:**

- sidecar: `make check` runs every module's tests plain and under `sidecar_testhooks`, then the leak leg, then
  `check/` under `sidecar_check`. The build runs it with `TEST_TIMEOUT=120m`, since the fault package once outgrew 60
  minutes on this loaded host. `fault-package-run-time` has since cut its hooks leg from 975 s to 561 s.
- server: run tests through the build's `.stack/server-test.sh <server checkout> <go test args>`. It keeps
  `server/test-env.sh`'s guards on.
- Gates: `sidecar-gate <gate> -list` lists a gate's rows. A full run needs the private stores and T3's layouts. M9's,
  M10's and the held gate's full runs have not been taken; only `-list` and direct package runs have.
- `tip-check` runs at every new sidecar tip. It runs:
  - `make check`;
  - server's untagged vet and a set of named audits: the root package's, and evshost's routes against
    `bringyour.yml`;
  - sdk's untagged vet and its whole root package on both legs, less two tests that fail only beside the rest of the
    package (section 7, item 5).

  Before 2026-11-21 it ran only five of the sdk root package's audits, and three of the package's tests were red for
  five hours unseen.

**Rules that bind reviewers as they bound the build:**

- **Never run the whole-suite `server/test.sh`, `connect/test.sh` or `sdk/test.sh`.** They take the shared
  `tests/network-intensive-suite-lock.sh`, which another team's campaign may hold. Run direct `go test` on the packages
  you touch.
- **Never dial loopback ports 5432, 6432 or 6379-6427.** They can be production data tunnels.
- **Keep `server/test-env.sh`'s attestation and dial guards on.** Never set `URNETWORK_TEST_REAL_VAULT`, and never run
  `xops/bin/by-*` scripts or migrations against anything but the private test stack.
- **Never read or copy vault values.**
- **Do not push, merge to `main`, or change anything on a real host.**
- **Leave alone what belongs to others.** The `urnetwork-local-pg` and `urnetwork-local-redis` containers and anything
  started from `~/urnetwork` belong to someone else.

**Failures that come from this host, not the code:**

- **Durable blob tests.** Twenty of them need a Linux ext4 host.
- **Private resources.** `TestIpInfo` and its neighbours need private resources the portable root lacks.
- **`-trimpath`.** Three env tests fail under it.
- **Python modules.** PyYAML and Jinja2 are not installed here, so several xops and connect Python tests cannot run.
- **`build/server`.** It is a stale copy, so the R-OPS-7 and D-OPS-6 matrix rows fail.
- **`auth.yml`.** oauth's twelve DB tests need one.
- **T3's stack.** It records no `settle_passed_build`, so the evs block's purge deletes nothing on T3.
- **Load.** `TestPrivacySearchQueryCanaries` is load-sensitive.

The full list is in the final design sweep's test notes.

## 7. Known gaps: the review's agenda

Each item was checked against the code at this update. Where a fix landed since the first version, the end of this
section says so.

**1. Host composition.** The review fixes wired much of what this item listed on 2026-11-20: search's index writer,
remote serving and scope masks; the record's evs streams, erasure index and component; and the mail sender's runner.
What is still missing:

- **Mail sending.** `SmtpSender` and `SmtpOutboxRunner` are built only when a prover is set
  (`mail_component_smtp.go`), and `cli/smtp_prover.go` returns none while no release pins a key set. So `CheckSend`
  still prices through `p/` records on every host.
- **Team start.** `SaveAclTeamStart` still has no caller. The first Owner's first config head signs the Team starter
  policy instead (307e4ab4).

Read against the code again on 2026-12-25, these four are no longer missing:

- **Executed drops.** A client bound to format 2 hands an executed drop to its Sidecar's `ApplyExecutedDrop`
  (2f390bfb), which passes it to the restore-point holder that `ur daemon` registers (b964b54b).
- **The DNS watch.** `ur daemon` runs one for each network it hosts (400b9347). It is given no strict validator, so
  `DnsWatch.StrictChain` still answers false there, and the mail receiver checks the strict chain itself (item 4).
- **evs mirror views.** The daemon keeps the full mirrors its designation asks for, gives them to its record, and
  `ur status` prints their coverage (8804f3e5).
- **Mail attachments.** A person saves one from the app (1632879f). Over MCP the links that `mail_read` names still
  answer not found, by design: an agent lists attachments and opens none (DESIGN-COMPUTE.md §23.4, CO-44).

To find more, search `drafted.txt` for "Nothing constructs", "no Sidecar builds", "nothing calls", "has no caller" and
"not wired". Check each hit against the code: the review fixes wired some after their entries were written.

**2. Owner decisions that put work in the review phase.**

- **QD-1028.** Move server-hosted sidecar code into `sidecar/{model,controller,work,handler}`. It runs as a barrier
  when the next phase starts.
- **QD-1035.** Done 2026-12-25: presence keys register with no attestation, and its verifier, vectors and labels are
  removed.
- **QD-1040.** MLS is set aside. Rework key formation onto KeyDelivery wraps, and keep the MLS code dark.
- **QD-706.** The settings sweep.
- **QD-641.** The storage-first engine work.
- **QD-1032.** The dark prefix rules stay off.
- **QD-1067 and QD-1068.**

**3. Gates that read missing or open.**

- M9's and M10's exits and the held gate list many rows as missing:
  - case-tiers with no registered builder: 33 at M10's exit and 17 cases in the held gate when counted on
    2026-11-20. Since then only FS-44, FS-45, FS-47, FS-53, FS-60, FS-61 and FS-116 to FS-118 have gained builders;
  - FI-13, FI-14, FI-25 and FI-26 are not bound. FS-118's case checks FI-14 through a case-local invariant of its own;
  - schedules that name no invariant: FS-99's cards, FS-107, FS-108 and FS-111. The first version also named FS-74,
    FS-75, FS-87 and FS-88, which already had case-local checks then. `gate_held_test.go` still lists FS-87's index and
    FS-88's searches as known failing;
  - S6 has its row in `sidecartest/scenario.go` but no registered test;
  - two inline paths do not call `InlinePath` yet: smtpedge's preamble gate (SMTP-M9-10) and evs's write-budget
    admission (EVSB-M2-06).
- The rows people, hardware or production owe are listed with the owner's steps.
- No T3 row has run the explorer's one-seed short form (owner decision 667), and nothing checks T3's registrations as
  `rules_testhooks_test.go` checks T2's.

**4. Items that deserve a careful eye first.**

- **The shared edge bearer.** tlsedge, smtpedge and mxedge share one bearer class. A stolen one can mark a Team's MX row
  verified or failing.
- **PgBouncer.** Its HBA rules and two `min_pool_size` readings have not been checked against a running PgBouncer 1.26.
- **Completion ERASEs (QD-1137).** A stray completion naming another erasure's key now blocks that erasure only where
  every key it named first was named again (3e04fc2d). evs still refuses a completion on a key whose last naming was a
  completion. Review the rule as a whole.
- **Directory erasure completion (QD-1158, QD-1160, QD-1161, QD-1166 to QD-1169).** It is built and tested on fakes
  only: no real-engine world holds M6 announce entries in a format-2 directory. A person's erasure whose card removal
  meets a path conflict stays incomplete until it runs again under a new id.
- **Git-mode export of an erased blob (QD-1156).** Export writes the blob's stub and rewrites the later commits under
  new oids, noting the originals. It is tested only on a stand-in evs, since no client of this codebase writes a
  git-mode push in a slot-keyed repo. A rewritten commit's gpgsig no longer verifies.
- **`mail_strict`.** The desktop receiver now checks the DNSSEC chain itself (connect 933c06eb, sidecar 4ba6bd62).
  DESIGN-DEFER.md still says C20 blocks `strict_chain`, and `DnsWatch` (item 1) answers false.
- **Policy tests.** An activated route grant meets no `ip:` check. The review-fix session has an open question on it
  (`review-fix-acl-test-activated-route`).
- **MTA-STS.**
  - A verification change with no writer reaches the zone only at the network's next sign-in or payment.
  - The reconcile's post-commit hint takes a pooled connection while its caller holds one.

**5. Test debt.**

- Mutation sweeps beyond spot mutants, fuzzing, exhaustive FS schedules, T3 runs of many format-2 cases, and
  benchmarks.
- Known flaky behaviour:
  - sdk's `TestDeviceLocalCloseAndWaitJoinsCurrentMuxPump` and `TestDeviceLocalCloseAndWaitJoinsRetiredMuxPump` fail
    only inside the whole package, on state other tests leave behind. `tip-check` skips both until sdk-test-isolation
    fixes them. The three sdk flakes found first are fixed; one was a real race, in which a camouflage report could go
    out under the next account's token.
  - `sidecartest`'s `FakeClock.Advance` can set the clock back under two movers.
- The fault package keeps five schedules whose connect clients ran in one process (FS-17, FS-38, FS-56, FS-98,
  FS-124). Darwin's ICMP fix (QD-1159, connect 7a8f2a3b) removes the reason, so they can move to child processes.

**6. Spec and doc drift.**

- `bringyour.yml` still words its 402 answers "with terms" (the segments PUT and the push POST).
- DESIGN-DEFER.md's C20 line (item 4).
- RECORD.md 5.7's open BASE row stays open, because `record_md_test.go` holds its sentence.
- The rest of what the final sweep left is in `.stack/state/final-design-sweep.md`.

**Fixed since the first version.** These no longer need a look:
- held drop jobs that lost their hold on a failed resume (c834387b, 5114b0fa);
- `IndexEraser`'s completion on real evs, where `Retained` always answered incomplete (3e04fc2d);
- `TestEvsMapperUploadsPartsAtOnce`'s hang (e6d91cc1);
- `bringyour.yml`'s evs refusal bodies and its served-set gap, and `check-routes.sh`'s blind spot for routes registered
  through `Routes()` (bc3d9488, bc8ab84d);
- QD-1084's clause registry, which has landed (its leftovers are in `review-phase-work.md`);
- most of item 1.

The review phase list in `.stack/state/review-phase-work.md` has each item with its source; `drafted.txt` has the
rest per task.

## 8. A suggested review order

Ordered by what a mistake would cost:

1. **The one rule and the metadata list.** Read `metadata_list.yml`, then `check/`'s fence and metadata tests. Look at
   every server-visible column, Redis key and log field, against D-TRUST-1 (a malicious, possibly compelled server)
   and I-4.
2. **evs.**
   - The push and commit path and its fence: `evsservice/push_commit.go` and `check.go`.
   - The formats: `protocol/evs.proto` and `EVS-FORMAT.md`.
   - Drops and holds: `drop_table.go`, `drop_job.go`, and the hold read at each DELETE.
   - Erasure and completion.
   - The verifying reader: `evs_reconstruct.go` and `evs_read_erased.go`.
   - `sidecartest/model/EvsCommit.tla` states the commit's properties. TLC reruns at the tip are owed.
3. **gkm and keys.** Generations and claims (`gkmservice/generations.go`); rotation, re-form and resume
   (`gkm_rotate.go`, `gkm_reform.go`, `gkm_sync.go`); recovery.
4. **ACL and teams.** The policy compiler and evaluator, seats, suspension and Team start.
5. **Mail and SMTP.** smtpproof and its `SPEC.md`; smtpedge's gate (`smtpedgeservice/gate.go`); mxedge's receivers and
   report intake; the sender and outbox; DKIM keys and custom domains.
6. **Abuse (§21).** Standing, suspension's effects, the mail pass and notices.
7. **DNS, certs and tlsedge.**
8. **The sdk bindings and the forwarding leg.** The forwarding leg is the `ios_extension` closure and its reviewed
   seams.
9. **Operations.** The warp fragments, the xops plays, PgBouncer, the roles, the Redis filter and §19's matrix.

## 9. Before anything deploys

Nothing in this list is done, and none of it is the review's to do. Each step is the owner's, at deploy, and the full
list with each step's order is in the final design sweep's owner steps.

- **The edges' restricted Postgres roles** (tlsedge, mxedge, smtpedge):
  - run their SQL and add their vault files;
  - add their PgBouncer entries;
  - deploy the HBA rules before adding their `userlist.txt` lines;
  - make 33 connection slots of room for the edges' budget.
- **The internal gate bearers** for edge, mxedge-platform, evs and gkm: draw them with `sidecarctl internal
  bearer-keygen`, and add api's verify entries.
- **The lb.** Fill in its allow-list site ranges, deploy its widened CORS list after the review phase (QD-221), and
  rebuild its image and units.
- **Key files.** Draw smtpedge's X-UR-Ref key file before M9's platform fragment. Draw the abuse mailbox's keys after
  the review phase.
- **The competition's `sidecar/1` release.** Record the patch validator's two digests when it is compiled (QD-874).
  Before the release is qualified, cut its three producers and three preparation programs again from main's, once
  main's team settles those and their pins (QD-1618; server's `connect/sim-latency/evaluator/container/README.md`,
  "Releases by source graph").
- **The Redis backup filter.** Deploy it.
- **Postmaster tools.** Register them.
- **The CLI's spellings.** Supply the owner's `design/UI.md` for the CLI's final spellings.
- **What production and hardware owe.** Soaks, the T4 to T6 runs, and the people's sign-offs that the gates read as
  open.

## 10. What happens next

The draft ended with:

1. **The final design sweep.** `dr9-final-sweep` and `dr10-late-fold` to `dr13-late-fold` folded every decision
   through QD-1169.
2. **A green tip-check**, at sidecar `515c42f9`.
3. **The last push of the `sidecar` branches**, at sidecar `515c42f9`.

The owner's first instruction for the next phase (2026-11-21) is end-to-end integration tests for the new server
services. They spin up all the server services and their clients and test concurrency, in the manner of
`server/connect`'s and `server/proxy`'s tests.

Progress at this update (2026-11-23), in `server/sidecare2e` and `server/sidecart3` (plan: `.stack/state/e2e-plan.md`):

- **The scenarios.** Eight cases run every block's host in one process, with real sidecar clients on real keys, chaos
  restarts of hosts and devices, and ledgers that reconcile exactly:
  - evs (`TestE2eEvsConcurrency`): many writers on one repo, exact-head races, drops, holds and erasure, evs restarts;
  - gkm (`TestE2eGkmConcurrency`, with its re-form and second-device cases): membership churn, rotation races,
    re-forms under contention, gkm restarts;
  - the owner's "blogger" case and "it bridge" case, the second now with no stand-ins left;
  - mail (`TestE2eMailConcurrency`), group mailboxes included;
  - dns and certificates (`TestE2eDnsCertsConcurrency`): the real certs worker against an in-process Pebble, dnsedge
    serving the challenges, and the desktop orderer's delegated DNS-01 path;
  - the control plane (`TestE2eControlPlaneConcurrency`, with chaos and quota cases), on a team network of several
    members and tagged sidecars;
  - churn load (`TestE2eChurnLoad`): fifteen worker kinds over rounds across every service, then exact ledgers.
- **Where they stand.** All eight passed once on sidecar `c88a64af`, and churn and gkm's side cases passed again on
  later tips. The main gkm case fails about one run in three, on varying checks, and the control-plane harness has a
  sync race when a member is removed; `e2e-flakes-final` is sorting both into case timing or product. Each case's
  file header lists its findings, fixed or open.
- **What they found.** Dozens of product bugs, each fixed on the `sidecar` branches or queued. The most serious, all
  fixed:
  - revoking the device that signed a network's ServiceSettings or VersioningRules forked every device of the network
    at the next base, for good (QD-1207);
  - repo paths untouched for two config bases became unreadable on every device (QD-1178);
  - after an api restart, a personal network whose base its second device signed was never loaded, and its exchange
    answered temporarily_unavailable (QD-1192);
  - published names never resolved to the edge, because nothing wrote the zones' `*` address records, and Team scope
    zones were never written at all;
  - a personal network's second device got no vault scope at the token exchange;
  - group mail answered delivered was lost at ingest (QD-1196);
  - a key rotation racing a re-form stranded a device on the old group (QD-1186 to QD-1188).
- **Decisions.** QD-1170 to QD-1232 and QD-1384 to QD-1387 were recorded under the owner's standing acceptance of
  recommended options, each in `.stack/decisions/RESOLUTIONS.md`, and design-records tracks have folded them all
  into DESIGN.md: `dr14-late-fold` QD-1170 to QD-1175 as owner decisions 685 to 690, `dr15-late-fold` QD-1176 to
  QD-1209 as 691 to 715 (QD-1195, a one-time landing allowance, as an unnumbered owner instruction),
  `dr16-late-fold` QD-1210 to QD-1225 as 716 to 725, and `dr17-late-fold` QD-1226 to QD-1232, QD-1384 and QD-1385
  as 726 to 732 and QD-1387 as 777 (QD-1227, landcheck's rules timeout, as an unnumbered owner instruction, and
  QD-1386, the compute catalog's tie rule, in DESIGN-COMPUTE-AMENDMENTS.md beside the compute plan's answers):
  - a forwarding role alarms a config generation it cannot open, and a listing off its chain (716);
  - a team member's removal ends the auth keys and API keys it made, so a re-join revives none (717);
  - topic `sock` is a raised clock (718);
  - the stock daemon signs EXACT_HEAD on every head a person's confirmed command saves, `ur bridge block` and a
    revocation's re-signed block included (719);
  - a team's security notices reach its Owners and Admins, and its wallet notices and billing mail its Owners and
    Billing admins, Owners first, each naming its network (720);
  - the account message outbox records a send's outcome on a context made after the send, so a slow send is not
    sent twice (721);
  - an evs statement before a reader's window still meets the refs-table rules that need no right at its pin
    (722);
  - a Team's earnings and payout-sent mail reach its Owners and Billing admins too, and its billing mail names the
    Team and its subscription (723);
  - sidecartest's Net joins the connect clients it ends, so nothing it ran outlives `Net.Close` (724);
  - the abuse action notice names the network it is about (725);
  - evs's and gkm's clients ride out api's gate lag on a new grant for §8.9's 5 s (726);
  - the minio fork moves the modules its shipped build reached 41 advisories through, takes go 1.27.4 and a
    govulncheck rule (727);
  - gkm admits api's own deposit token at the drop-key route, so DMARC reports seal to the network's mail key (728);
  - an owned ref's queue holds on the token exchange's refusal for good whichever client asked (729);
  - connect answers a restarted edge's first stream without its resend backoff (730), decided ahead of its code;
  - the zone watch runs where the CT watch does, in `ur daemon` and the sdk's desktop class (731);
  - the golang.org/x modules move together, normalizer 1 re-pinned at x/text v0.44.0 (732);
  - a DelegationWrap the delivery checks refuse poisons no generation at a VPN component's Forwarder (777), built on
    `forwarder-rotation-delivery-checks`, which had not landed when the fold numbered it.
- **The compute design.** The owner wrote DESIGN-COMPUTE.md on 2026-11-23 and 2026-11-24 (inference, the Harness,
  the compute balance, the gateway, enclaves, web search and fetch, mail and calendar for agents, context history,
  connected services, listeners and automatic approvals) and asked that it be drafted, which the compute tracks do on
  the `sidecar` branches (`.stack/plan/COMPUTE-PLAN.md`). `dr17-late-fold` entered its owner statements CO-1 to CO-44
  as owner decisions 733 to 776 and folded its Appendix D's amendments into DESIGN.md and RECORD.md; its wire
  additions join DESIGN.md's fences with their code. The answers to the compute planner's questions, QD-1233 to
  QD-1383, and QD-1386 are in DESIGN-COMPUTE-AMENDMENTS.md until the owner revises DESIGN-COMPUTE.md.
- **Still to do in this phase:** the queued fix tracks (`.stack/scratch/lanes/pending-fix-tracks.json`), among them
  `connect-restart-first-stream`, which builds 730 (`net-close-joins-clients` and `abuse-notice-names-network` have
  built 724 and 725), and the plan's step 5, a nightly leg that runs a bounded e2e subset and the sidecar-related
  server packages' own tests.

Then come:

- the rest of the review phase, which this document opens;
- the apps' UI;
- QD-1028's layout move, which runs as a barrier in the next phase.

Findings are most useful as concrete inputs and the wrong output or crash they cause, each tied to the decision or
section it breaks.

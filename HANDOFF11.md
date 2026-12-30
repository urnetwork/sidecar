# HANDOFF11: SPLIT1 handoff (paused 2026-12-10)

This is for the next developer, so that you can resume the SPLIT1 work: the 110 Storage (814) and Signatures (821) tracks owned by this workspace.

All implementation work is finished. **What remains is landing 52 tracks**, then the deferred gates, then the final `SPLIT1-HANDOFF.md` for the main implementer.

Nothing has been pushed anywhere. All work is local, on `sc/<track>` branches and on each repo's local `sidecar` branch.

## 1. Goal and the user's instructions

- **Goal.** Implement every track listed in `SPLIT1.md` and land it into the `sidecar` branches. Then write `SPLIT1-HANDOFF.md` with the final status; the main implementer merges the work from there.
- **Landing rule.** Land a track only when there's no more work that can be done here. Remaining items are acceptable if they're deferred gates, prerequisites outside the split, or owner decisions.
- **Order and checks.** Land in dependency order. Every landing must build, and pass its correctness tests, on the new line.
- **Testing policy.** Run correctness tests only, with `-p 4 -timeout 60m` and `GOWORK=off`. Every gate that needs a quiet machine, every performance test (`*WorkingSet*`, `*Budget*`, `*Heap*`, `*Thousand*`, `*Load*`, benchmarks) and `landcheck` is deferred to the end.
- **Agents.** Use workflows with up to 20 parallel agents, on Opus 5.5 at max effort.
- **Never:**
  - push;
  - touch production hosts, secrets, real keys or certificates, or hold a key ceremony;
  - fabricate stand-in vault secrets (auth.yml, tls.yml, apple_roots.pem, pro.yml are environment-held);
  - use sleeps in tests (use barriers or fake clocks).
- **Questions.** Ask open questions one at a time. Use the work disk for scratch files, never `/tmp`.

## 2. Layout

- The `split1` folder: everything.
  - `AGENT-RULES.md`: the rules every agent follows. Read it in full; it carries every decision that's in force.
  - `HANDBACK-NOTES.md`: a running log of every finding, decision, owner item and environment limit. It's the source for `SPLIT1-HANDOFF.md`.
  - `ws/`: pinned checkouts of sidecar, server, sdk, warp, connect, build, xops, config and operator-core, plus the build's workspace folder, which holds the plan, briefs, questions and decisions.
  - `ws/.tracks/<track>/<repo>`: per-track worktrees on `sc/<track>`; the track's other repos are symlinks.
  - `mk-track.sh`: sets up a track's worktrees.
  - `land-track.sh <track>`: lands a track. It takes a lock (`land/lock`) and lands in every repo or none. It refuses STUB commits, a branch that doesn't contain the current `sidecar`, a dirty pinned checkout, or a track marked busy in `land/busy/`. Exit codes: 0 means landed, 2 refused, 3 `sidecar` moved (re-merge and retry).
  - `land-status.sh <track>...`: prints `landed` or `pending` for each track.
  - `land/`, the landing state:
    - `landed.txt`: the ledger, one line per track and repo with the commit and time.
    - `landed-tracks.txt` and `pending-tracks.txt`: snapshots taken at the pause.
    - `deps.json`: the full dependency graph, which has no cycles. It is the union of the plan's preds, the workflow's preds, and the edges from the old leaked commits (see §5).
    - `wf-sig.json`, `wf-storage.json`, `wf-third.json`, `wf-mail.json`: the args for the four landing workflows.
    - `land-wf.js`: the landing workflow script.
    - `held/<track>`: a one-line reason for each held track (currently none). `busy/`: tracks being worked on by another agent (currently none).
  - `tmp/<track>/`: logs from each track's runs. `gocache/<track>`: per-track Go caches.
- **Guard hook.** Every pinned repo has a `reference-transaction` git hook that refuses any move of `sidecar`. `land-track.sh` disables it around its own merge and restores it.

Never run branch-changing git commands in `ws/<repo>`. The only exception is `land-track.sh`.

## 3. Current state at the pause

| | Count |
|---|---|
| Implemented, with a report on file | 110 of 110 |
| Landed on `sidecar` | **58** (list in `land/landed-tracks.txt`) |
| Pending landing | **52** (list in `land/pending-tracks.txt`) |
| Held | 0 |

**Pinned `sidecar` heads at the pause:** sidecar a12d858d, server c37d09a86, sdk c157ab42, warp 6116601, connect e9dd17a7, build a6e3b9a, xops 1eac202, config 00420d2, operator-core aa40c0e.

All four landing workflows ended when the usage limit was hit. Every agent stopped, and no workflow is running. The pinned checkouts are clean, every guard hook is in place, the lock is free, and no tests are running.

**Ready to land now** (all predecessors landed): sig-headcheck, sig-rows-bridge, sig-token-jwt, storage-community-api, storage-grace-team, storage-migrate-keys and storage-socket-hints. These stopped mid-landing when the limit hit (sig-rows-config has landed). Two worktrees were left **mid-merge**, with `git merge sidecar` begun and conflicts unresolved:
- `ws/.tracks/sig-headcheck/sidecar` (587 changed paths)
- `ws/.tracks/sig-rows-bridge/sidecar` (556 changed paths)

Either finish each merge (resolve, test, commit) or run `git merge --abort` there and let the landing agent redo it. Every other track worktree I checked is clean.

The workflow results recorded these as "held", but only because the agents died. That label isn't real: `land/held/` is empty.

## 4. How to resume

1. **Check the environment first.**
   - the work disk is 98% full (45 GB free). The per-track Go caches total about 1.2 TB, and several agents hit "no space left on device".
   - Before resuming, free space: `go clean -cache` with `GOCACHE` set to each landed track's cache under `gocache/`. Those tracks are done, so their caches can go.
   - Then check that the pinned checkouts are clean and no hook is left as `reference-transaction.off`.
2. **Restart the landing workflows.** They're idempotent. A track in the args file's `landed` list returns at once with no agent. For any other track that has already landed, the agent finds nothing to do: `land-track.sh` prints `NOTHING TO LAND` and exits 0. That still costs an agent run. Run `land/land-wf.js` four times, once per args file: `wf-sig.json`, `wf-storage.json`, `wf-third.json` and `wf-mail.json`. Each workflow runs up to 10 agents.
   - It's simplest to first add every landed track from `land/landed-tracks.txt` to each args file's `landed` list.
   - Agents poll `land-status.sh` for predecessors that another workflow lands.
3. **Watch progress.**
   - `land/landed.txt` grows as tracks land.
   - `land/held/` gets a file for any track that truly can't land.
   - If a track is held, every track built on it is held too. Fix it on its branch and rerun.
4. **After the last track lands:**
   - Run every deferred gate and performance test once, on a quiet machine: `landcheck` per repo, check/'s `TestHygiene` with every leg, and the working-set and heap probes.
   - Fix what's real; label what's environment.
   - Then write `SPLIT1-HANDOFF.md` from `HANDBACK-NOTES.md` and the workflow results: what landed at which commit, what's held and why, open owner items, environment limits and test results. Put it in the `split1` folder, and commit it on the landed `sidecar` line of the sidecar repo (no push).

## 5. Decisions in force

All of these are already in `AGENT-RULES.md` and `HANDBACK-NOTES.md`.

**Owner decisions:**
- 821: Ed25519 + ML-DSA-65 double signatures.
- 822: release keys are RSA-4096 + ML-DSA-87.
- RECORD.md's single tag is correct.
- §11.15's 4 MiB cap stands, and config log verification streams.

**User decisions:**
- **Seam naming:** use `bridge.SigningPublicKeyHash` for the seam, not `SigningKeyHash`.
- **Leaks resolved by stacking:** commits from sig-seam-identity, storage-daemon-core, sig-rows-config and storage-sockets-server that leaked through earlier pin moves count as official predecessors. Never strip them. The edges are in `deps.json`.
- **sig-plan-chrome-hello:** both modes are built, with Chrome's hello as the default. The owner flips one line, `ServicePlatformTransports` in `DefaultServiceKeyExchangeSettings`.
- **Community grace:**
  - re-payment clears `grace_end_time` in the payment's own transaction;
  - CommunityTier is wired into all four AclGateApiSource hosts;
  - the tick task skips networks in grace.
- **Revocation is final:** a removed sidecar re-enrolls only under a new `sidecar_id`.
- **storage-mail-paired-wake-kind:** keep `EVS_HEAD_CHANGED` on `evs:<mailbox repo>`. `MAIL_RECEIVED` is dropped.
- **warp `SO_REUSEPORT`:** fixed using `golang.org/x/sys/unix` v0.45.0 (landed).
- **Owner items only:** sig-plan-lb-openssl (the lb image needs OpenSSL 3.5+ with X25519MLKEM768, and an owner deploy) and regenerating warp's nginx parity fixture.
- **Stubs:** the smallest stand-in for an outside prerequisite, in one commit titled `STUB <track> — do not land`. Landing reverts it, or holds the track if it can't build without it.

## 6. Known issues for whoever lands next

- **Cross-compile legs (rule LANDING LEGS in AGENT-RULES).** Unlanded branches carry known breaks:
  - js/wasm: `osStoreBackend` (from 90ea3adb);
  - sidecar_http: `EvsClient`, from storage-migrate-engine 8bd6250b;
  - the iOS extension leg: about 50 errors in `storage_migrate*.go`, `evs_client.go`, `evs_http.go`, `gkm_*`, `identity_*` and `rpc_restricted.go`.

  The track that introduced each break must fix it before landing.
- **On the pin already:** the js/wasm untagged *test* build fails with `storage_log_routes_test.go:557: undefined: sidecar.EvsTestHeapProbeInChild` (from fb2f9c9c in storage-log-sequencer's line).
- **storage-grace-team.** `TestDowngradeGraceTeamRenewalInsideTheGraceRestoresIt` asserts that the pass clears the grace (`step.cleared == 1`). Once storage-community-api lands, the payment clears it first. Update the assertion when they meet.
- **Failures that predate this work (environment or other teams):**
  - `TestAuthorizationCodeExchange` (needs auth.yml);
  - `TestStripePartialRefundKeepsTheWindow` (needs pro.yml);
  - `TestExchangeInReseedMode` (no DB fixture since 2026-11-11);
  - `TestActivationTicksKeepAMinuteApart` (broken by 476238d89);
  - `TestComputeApiRoutesServeTheNetworkCredential` (expects 501 from routes that have since been built);
  - `TestMergeTextAgainstStockGit` (host git 2.43.0);
  - 25 sdk device_sidecar tests ("posture refused: a base by no config writer").
- **Build errors from sig-token-keys 5570bb458.** Server pending-leg test builds fail with `undefined: err`. It was fixed in `api/` (f4d4973ca on sc/storage-community-api), but `cli/all/installs_writers_db_test.go:304` still has it.
- **sidecartest `TestSchemaGuard`:** `testdata/metadata/fields.yml` lacks `SidecarRow.identity_key_sha256` and `DelegationRow.pubkey_sha256`. sig-rows-config's line should add them.
- **Environment limits** (not fixable here): the server's private vault, MinIO, the DNS conformance image, ICMP, device runs, and darwin/windows/gomobile runners.

## 7. Open items for the owner

These are in `HANDBACK-NOTES.md` with full detail.

**Owner questions:**
- sig-plan-chrome-hello: flip the default to post-quantum or not.
- sig-plan-lb-openssl: the lb image and its deploy.
- The nginx parity fixture.
- Approval to push connect.

**Community findings** (from the storage-community-* tracks):
- A paid network that's still local before adoption is read five different ways. The owner should pick one.
- DNS during a grace: a host registered in a grace signs in but gets no DNS.
- `AdvanceAclHeadsAfterRestore` skips networks in grace.
- `NetworkLogLocal` writes on every read and also drives zone mail-policy reconciles.

**Design text.** `sc/design-records-split1` (sidecar, head c20cec84) holds the six drafted fixes, for review and **not** landed. Its open notes:
- the hosted RESOURCE_EXHAUSTED wording;
- QD-1570's admission fields;
- the QD-1561 lift details;
- §8.8's on-disk index layout;
- how a new `sidecar_id` is admitted after final revocation.

It also adds the section "Decisions relayed to the SPLIT1 work" to owner/DECISIONS.md.

**More design wording to fold in:**
- §15.4 and D-MAIL-22 versus FS-148: the receiver chooses the send route.
- QD-1684: the paired mail wake moves into v1, which §15.4 and DESIGN-DEFER don't yet say.

**Follow-ups:**
- In post-quantum mode, a missing group surfaces as a TLS alert, not UNAVAILABLE. Fixing it needs a connect hook.
- The sdk's own connect strategy has no ServiceKeyExchange switch.
- support_service.go's and tls_edge_login.go's clients don't follow the service TLS rule.

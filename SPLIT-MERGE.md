# SPLIT1 integration and continuation

The split runner paused track development at **91 of 110 tracks landed locally, with 19 pending**. The main runner owns the remaining work. [HANDOFF11.md](HANDOFF11.md) describes the workflow but its December 10 counts and pins are historical. [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md) records the implementation assumptions.

## Integration status

The accepted split tip was merged into `origin/sidecar` in merge commit `2a10f74de82c649962738851af5c10ec015a2e83`. Its parents are the upstream handoff commit `a72c3a86` and the accepted split tip `e0c2a5a8`. Use the latest `origin/sidecar` to continue the 19 pending tracks. The earlier integration instructions and conflict list below record how the completed merge was prepared. The shared-host integration worktree now contains the merged line.

Post-merge checks passed for the focused root suites in plain and `sidecar_testhooks` builds, the CLI smoke tests over an isolated Unix socket, the protocol and WebAssembly signature tests, and the separated synthetic enclave fixtures. The tagged CLI end-to-end tests compiled. Full end-to-end execution and quiet performance qualification remain open. Local receipts are under `/mnt/data/urnetwork/split1/merge-handoff/`.

## Integration target and source

- GitHub target is `urnetwork/sidecar:sidecar`. Upstream was `b25637b8bbb55ef2a5a09d7cb3324f6e3f7e3895` when the merge was previewed.
- The split's accepted Sidecar tip is `e0c2a5a89abce2538696b188818c0e32f49ebde7`, checkpoint branch `split1/sidecar-20261213`. This tip contains the locally landed Sidecar work. Pending track branches and detached candidates need individual review and integration.
- The merge base was `4cc90f09b0dd7bcfa5a480fe3aafcca6e58f8be0`. The preview identified 70 conflicted paths, including ACL, EVS, config, session and harness code. The split tip is preserved separately so the unresolved merge cannot replace the current upstream code.
- Companion split pins on this host are SDK `284230a7`, Server `0636d27b`, Connect `e94f6a0f`, Warp `6116601`, Build `a6e3b9a`, XOps `1eac202`, Config `00420d2`, and Operator Core `aa40c0e`. Coordinate compatible companion pins when merging. The source checkouts are under `/mnt/data/urnetwork/split1/ws/`.
- The shared-host export is `/mnt/data/urnetwork/split1/merge-handoff/`. It contains all-branch Sidecar, SDK, Server and Connect bundles, a T47 draft and evidence packet archive, and `SHA256SUMS`. Use `git bundle verify` before importing any bundle. The original split workspace keeps the rest of the test receipts and track worktrees.

## Merge and resume

1. Fetch the latest upstream and the split checkpoint. The shared-host worktree at `/mnt/data/urnetwork/sidecar-split-integration` holds the started merge. Inspect it with `git status` before continuing. If working on another host or starting over from a newer upstream tip, create a fresh integration worktree with the commands below. Leave the pinned split checkouts and their reference hooks intact.

   ```sh
   git fetch origin sidecar split1/sidecar-20261213
   git worktree add -b integrate/split1 /mnt/data/urnetwork/sidecar-split-integration origin/sidecar
   git -C /mnt/data/urnetwork/sidecar-split-integration merge --no-ff --no-commit origin/split1/sidecar-20261213
   ```

2. Resolve conflicts against the latest upstream and the landed track ledger. Review both sides for every conflicted behavior. Start with interface and proof contracts, then their EVS, ACL, session and CLI callers. Check `git diff --name-only --diff-filter=U` and `git diff --check`. Run offline correctness tests on the merged source and compatible pins with `GOWORK=off`, `-p 4` and `-timeout 60m`. Verify that the merge commit contains both upstream and the split tip before pushing to `sidecar`.
3. Use `/mnt/data/urnetwork/split1/land/landed.txt`, `land/landed-tracks.txt`, `land/pending-tracks.txt`, and `land/deps.json` as the landing ledger and graph. `HANDBACK-NOTES.md` under that split root has the detailed evidence and held prerequisites. Continue the remaining tracks in order rather than merging every `sc/*` branch into the target. Record the final consolidated evidence in `SPLIT1-HANDOFF.md`.
4. Keep one owner per exact compiler action and reuse the verified compiler cache. The final quiet phase still includes working-set and heap probes, benchmarks, landcheck and hygiene as recorded in HANDOFF11.

## Frontier at pause

- **T47 Storage RECORD Community.** The latest focused host Close candidate `a2ff6178` passed in both native profiles. Its receipt is `tmp/assumptions-runtime-prep.n4kgYTru/outer/t47-attempt-close-a2ff6178` under the split root, seal `55358fdb4b0194671307b066b611906af2b66a352b9b47029338a3c93a45b196`. The corrected daemon successor `01604542` is in `tmp/storage-record-community/daemon-hosts-a2ff6178.3chKMQLl`. The explicit instance lock successor `26a80c73` is in `tmp/storage-record-community/instance-lock-a2ff6178.jDSkRSh0`. Treat those two successors as source drafts at handoff and verify their manifests, exact review and runtime before adopting. The daemon focus uses a mock listener and CLI lifecycle fixtures. The two legacy AF_UNIX controls need their separate local-only harness. Production activation and the 4 MiB holder requirement are open.
- **Deferred T47 memory probe.** The private source-reviewed fixture `d41a695f` is in `tmp/storage-record-community/pin-holder-audit-a2ff6178.0CnKVRsi`, seal `eccf50476007efba52b5b89316ad6e17e441ab006bb20b21ade1f6d6c5bbe99c`. It measures one synthetic private sync and page workload. The ordinary reader control remains separate. Run them in the final quiet phase and qualify the complete workload independently.
- **T52 MCP Community.** The `8ecf3cbe` bounded observation candidate passed both native profiles. Trusted cross-endpoint byte attribution and physical carrier provenance remain open.
- **T56 Compute History.** The `3b639e05` compatible candidate passed focused native coverage. The plan's external `prog-m13-03` continuation remains missing. T47 is a source integration point for this candidate.
- **Other frontier roots.** T23 Daemon Migrate, T81 Compute Programs and Session Proof still have owner or source dependencies recorded in `HANDBACK-NOTES.md` and `land/held/`. The phone-backup read view and local migration status correction have separate evidence there. Thirteen pending tracks are downstream of the frontier roots.

## Conflicted paths in the preview

- `DESIGN.md`
- `acl_compute_repo_kinds_test.go`
- `acl_evs.go`
- `acl_gate_networks_test.go`
- `acl_gate_test.go`
- `acl_statement.go`
- `acl_statement_repo.go`
- `acl_validate.go`
- `agents_status.go`
- `agents_tools.go`
- `check/conformance_test.go`
- `cli/daemon_search_contract_test.go`
- `cli/daemon_search_erasure_formats_test.go`
- `computeservice/routes_design.go`
- `computeservice/routes_test.go`
- `config_apply.go`
- `config_base.go`
- `config_indexer.go`
- `controller/compute_ledger.go`
- `design/source/asm/assemble10.py`
- `design/source/asm/cites10.py`
- `design/source/asm/data_front10.py`
- `design/source/asm/data_registers10.py`
- `design/source/asm/validate10.py`
- `design/source/owner/DECISIONS.md`
- `device/bridge_route_test.go`
- `dnsservice/edge_admission.go`
- `dnsservice/edge_admission_test.go`
- `evs_client.go`
- `evs_component.go`
- `evs_epoch.go`
- `evs_http.go`
- `evs_mirror_cache.go`
- `evs_mirror_cache_test.go`
- `evs_plan.go`
- `evs_push.go`
- `evs_read.go`
- `evs_receipt_gate.go`
- `evs_repo_state.go`
- `evsservice/repo_test.go`
- `gkm_recovery.go`
- `gkm_reform.go`
- `harness.go`
- `harness_agent.go`
- `harness_compact.go`
- `harness_event.go`
- `harness_record.go`
- `harness_reopen.go`
- `harness_run.go`
- `harness_turn.go`
- `infer_check.go`
- `infer_direct_test.go`
- `infer_manifest.go`
- `infer_router.go`
- `listeners_repo.go`
- `mail_client_apps_test.go`
- `member_replica.go`
- `mls_extension.go`
- `model/compute_op.go`
- `search_time_bounds_contract_test.go`
- `session_continue.go`
- `session_format.go`
- `session_journal.go`
- `session_parts.go`
- `session_render.go`
- `session_render_harness.go`
- `sidecar_config_follower.go`
- `sidecartest/fake_evs_twins.go`
- `support_client.go`
- `tls_publish.go`

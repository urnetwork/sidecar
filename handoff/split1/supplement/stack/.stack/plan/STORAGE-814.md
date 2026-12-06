# Storage islands and the cloud wizard: the plan for owner decisions 816 and 817 (planning agent, 2026-12-01; read-only survey)

> SPLIT1 excerpt. This dated planning document retains shared context and the 65 transferred storage track sections present in the source. The [coverage index](SPLIT1-COVERAGE.json) identifies the additional scheduler-only storage track. The [ownership ledger](../state/split1-tracks.json) supplies current transfer scope and precedence. Historical status, dependencies and out-of-scope topic mentions in the shared sections describe the planning snapshot.

Placed by .stack/briefs/plan-storage-814-817.md, from the owner's handoff of 2026-12-01
(.stack/briefs/handoffs/handoff-2026-12-01-storage-islands.md: "pleasse incorporate these into the implementation
plan"). Planned from the owner's design at sidecar 0903e6e8 (a65d76c1 and 250f1cf3 merged on origin; not yet merged
locally: design-merge-814 merges it), read with `git -C sidecar show 0903e6e8:<path>`: STORAGE-HANDOFF.md first, then
owner decisions 814 to 817 in design/source/owner/DECISIONS.md and the sections STORAGE-HANDOFF.md section 3 names.
Surveyed at sidecar 60609048, server ddc02fe17 (before main-merge-server), sdk, connect, warp, build and operator-core
on their `sidecar` branches. I edited nothing in any repo. Track briefs cite this file. Paths are relative to
the sibling workspace root.

The plan's questions are `.stack/questions/storage-plan-*.md` (section 7). Every track builds on each question's
recommendation unless `.stack/decisions/RESOLUTIONS.md` records another answer; section 7 names the tracks a different
answer would move. Owner decisions 814 to 817 are cited in the owner's numbering throughout (section 0).

Contents: 0 before anything runs; 1 what the decisions change; 2 where the code stands; 3 names fixed by this plan;
4 tracks; 5 tests, invariants, exit criteria and the ledger; 6 the sdk surfaces and what is the UI developer's;
7 questions and readings; 8 what a design-records fold owes; 9 the owner's open proposals; 10 follow-ups, risks and
owner steps; 11 not covered.

## 0. Before anything runs

1. **design-merge-814 lands first** (queued, after integration-merge-1201). It merges 0903e6e8 and, by its brief,
   declares only what makes a committed test fail on the design: the fenced wire (`IndexerSet.store = 6`,
   `IndexerRow.store = 7`, `SIDECAR_CAPABILITY_PERSISTENT_DISK = 16`, `SIDECAR_CAPABILITY_PAIRED = 32`,
   `SIDECAR_REVOKE_REASON_UNPAIRED = 5` and `EvsMoved`, since `TestDeclarationsMatchTheirFences` fails on a fenced
   field or value left undeclared), §2.8's changed rows, and the fault catalog's FS-127 to FS-149, FI-31 to FI-35 and
   re-gated rows. The design commit also registers S14 in `sidecartest/scenario.go`, which turns the local
   `scenario_test.go` red (it expects S14 refused and 15 rows), so the merge updates that test too. Every track here
   comes after it.
2. **Two numbering collisions need an answer before or inside that merge.**
   - Owner decisions 814 to 817 (the owner's, 0903e6e8) collide with the local sidecar's eighteenth fold (5baa2868),
     which numbered the build's answers 814 to 819. 5baa2868 is not in 0903e6e8, so the merge conflicts in
     DECISIONS.md and "owner decision 816" would name two decisions. Question `storage-plan-decision-numbers`
     recommends renumbering the build's fold to 818 to 823 through design/source/ and build.sh inside the merge.
   - The running compute track enc-m14-01 (ENC-M14-03, not yet at config.proto) plans `IndexerSet.enclave_id = 6`,
     the field the owner's design fences as `store`. Question `storage-plan-indexerset-field-numbers` recommends
     sending enclave_id to field 7 now.
3. **main-merge-server** is pending (blocked on sn's main, QD-1530, per f46g's history). Every server track here comes
   after it; server's line numbers in this plan are pre-merge, so tracks read files fresh.
4. **The owner's Blobs commit** (owner decisions 814 and 815: `Blob`, `BlobBudget`, `BlobSource`, streaming seals and
   segment PUTs) is not in sidecar yet; no `Blob` type exists and `evs_upload.go:371-385` and `evs_reseed.go:682` still
   read whole segments. Tracks whose working-set tests stream segments through the client name it in their after
   notes; their other work does not wait. If the commit brings a child-process probe, it replaces
   `sidecartest/heapprobe` (storage-harness).
5. **The compute plan's enclave milestones move.** D-CPHASE-10 brings the enclave platform for GCP and AWS from M14 to
   M8, so ENC-M14-01/02/03/09, -07/08/17, -10/11/12, -15/16, -24/25/26 and -28, ATTEST-M14-05, CTEST-M14-01/02,
   CACL-M14-01 and SSH-M14-01 to -08 gate M8's cloud enclaves. This plan does not edit the compute plan; the cloud
   tracks name them in their after lists, and the orchestrator relabels them if it wants the ledger to read M8.

6. **The owner's simplification of 2026-12-02** (.stack/plan/simplify/APPLY.md; COMPUTE-PLAN.md's "Simplification of 2026-12-02") answered section 9's five open items, each now built as its track's note says: D-QUOTA-18 adopted (QD-1680, T28), D-BRIDGE-30 adopted (QD-1681, T17), D-TEAM-42's removal clause declined (QD-1682, T48), D-MAIL-22's phone clause adopted (QD-1683, T77), and a push wake for a closed paired app in v1 (QD-1684, the new T83 `storage-mail-paired-wake`). It also changes the cloud tracks: no cloud credential sharing in v1 (QD-1670, T69, T73, T74); no freshness ticket and no per-attach evidence for the person's own cloud (QD-1666, QD-1668, T71); Google Cloud keeps TDX and SEV-SNP with its vTPM path (QD-1667, T70); and point 5's M8 gate narrows (QD-1665): ENC-M14-07 alone (the core verifier), ENC-M14-08 and -17 in the compute track enc-m14-08, ENC-M14-27 in enc-m14-28, and SSH-M14-01, -02, -03, -05 and -07 (minimal SSH, QD-1635), with no wait on the broker's orchestrator (enc-m14-04, held) or on Bittensor's adapters. storage-wire no longer waits on prog-m13-01 (QD-1642) and storage-compute-broker follows the fix track bal-overrun-charge-network in place of gamma-m12-09 (QD-1638, QD-1678).

## 1. What the decisions change

- **Community keeps nothing on URnetwork's servers** (816). Each device's storage service, evs's and gkm's own code
  over a local disk backend, holds the store: its island while there is no store indexer, or the network store on
  the store indexer (an always-on `ur daemon`, a cloud indexer, or an indexer enclave on a persistent disk). The
  holder plays every hosted role for its store, the authorization log's verifier and sequencer included, keyless.
- **Devices reach a store they do not hold over `evs/store`**, a sockets name carrying evs's, gkm's and the log's
  routes end to end, found through sockets' new listeners list, with a cache and a write queue for when the holder is
  away. Pro and Team are unchanged.
- **Content changes stores only by migration**: islands into the network store, any local store into the hosted one
  at an upgrade, the hosted store down in a downgrade's 30-day or a lapse's 90-day grace (mail still arriving in a
  lapse), store moves, removals, imports; clashes asked one at a time.
- **On Community gates check membership alone**; each device enforces its store's signed policy; a revoking device
  removes the client at api. With no store indexer, two islands may **pair** for reach alone.
- **Mail on Community** has one receiver, the holder of the mail repos, found on `smtp/25/mx`; a device paired with it
  reads and sends through it.
- **The cloud wizard** (817) sets up indexers and confidential-VM enclaves in the person's own GCP or AWS account,
  billed there, credentials kept on the device, bringing the enclave platform for those clouds into M8.
- **814 and 815 bind every new path**: streaming through Blobs under §11.15's 4 MiB, each with a child-process
  working-set test that fails on the code before it.

## 2. Where the code stands

**Nothing of 816 or 817 exists.** No `storage_` or `cloud_` file, no `SidecarConnectSettings.StorageEngines`, no
`SidecarStorageSettings` or `SidecarStorageState`, no `storage` event kind, no `evs/store`, no listeners list, no island
Genesis, no capability bits 4 or 5 or reason 5 in code, no `IndexerSet.store`, no `POST /network/config/adopt`, no
`POST /sidecar/hint`, no grace, no remote mail, no cloud adapter, no Blob type. The existing `identity_pair.go`,
`daemon_pair.go` and `Sidecar.Pair` are §5.8's app-to-daemon pairing (CORE-M8-02): island pairing must not reuse those
names.

**The hosted engines** (sidecar/evsservice, gkmservice) import the root, so the root's `storage_` files cannot import
them (check's layering rule, R-REPO-5): they come in through an injected constructor, as `SmtpProver` does
(settings_connect.go:29, cli/cmd_daemon.go:638). Both guards require `Authorization: Bearer` (engine.go:491-610,
service.go:337), require Blobs, Metrics and Budget, wrap Blobs so an unclassed metadata write fails, read a ClockCheck
whose nil is unsure (pushes then 503), and read Redis for `{evsl_}`, `{evsc_}`, `{evsq_}`, `{evsh_}`, `{evsd_}`,
`{evsn_}`, `{nvb_}`, `{gka_}` and `{acl_}v|e|q`. Their jobs (GC, evacuation, nightly, collect, lease sweep, epoch
copy, shred, reconcile, drop) are registered by server/taskworker, not the engines. sidecartest's blobsuite and
redissuite are backend-neutral; no fake filesystem or `PowerLoss` exists.

**The authorization log has two copies**: server's `model.ConfigLogSequencer` (config_log_model.go, over
`sidecar.NewConfigLogRowsOnly` and a BlobCluster, with Redis, effects, write budget and tier hooks) and sidecartest's
`FakeApi` (fake_api_config.go), both held to `RunConfigLogStoreSuite`. A third copy at the holder would break "one
code path", so storage-log-sequencer moves the core into the root first.

**Clients point at hosted services only.** `Sidecar.EvsClientArgs` (evs_member_args.go:19), `GkmApiArgs`
(gkm_upkeep.go:864) and `SidecarApi` (the log, with the api jwt and DPoP proof, which I-7 forbids sending to another
device) are fixed; the follower anchors on one `Sidecar.Anchor()` and one `authlog/`. The sealed mirror
(`evs_mirror*.go`) and the desktop-only git journal (`evs_local_journal.go`) are the cache's and queue's foundations;
`EvsRepo.Write` and deposits are synchronous.

**Sockets have no Community path**: a network with no log at api never loads in `AclGateCache`, so sockets answers
unavailable; the route table has no `/socket/listeners`; server's socket store is a positional record; Hello refuses an
unadmitted peer (`errHelloUnadmitted`), so neither a joiner nor a peer of another island can hold a session.

**Mail's receiver** listens on `smtp/25/mx` with no listing, race or withdrawal; the edges already give a temporary
failure with no receiver (`mxSessionResultNoReceiver`), so they need no change.

**Server** has the tier reads (`NetworkTierOf`, `NetworkDowngradeTime`), MG2's pending `network_quota_state` with no
grace, `free.sidecar.storage: 1gib` (the design says 0; at 0 today's code would mark every Community row over), the
orphan-log deletion path (`server/sidecarrestore/orphan_logs.go`), the account message outbox and the billing
recipients rule (`securityNoticeBillingRecipientsInTx`); no market cancellation reason is read.

**Compute**: `attest_tdx.go` and `attest_snp.go` (VCEK and VLEK, so AWS's reports are covered) and the policy types
have landed; the enclave formats are in flight on enc-m14-01; nothing checks Google's launch endorsement or vTPM.

**Tests**: the fault catalog holds FS-1 to FS-126 and FI-1 to FI-30 (`catalogRowCount` 126); the design commit
registers S14 in `sidecartest/scenario.go` under owner task EVS1-M5-01, which no plan JSON holds, while the local
`scenario_test.go` still expects S14 refused and 15 rows; no test samples `/gc/heap/live:bytes` in a child process.

## 3. Names fixed by this plan, so the lanes agree

Names and numbers DESIGN.md does not write. Question `storage-plan-wire-numbers` asks the owner to take the wire ones;
section 8 lists them for design-records.

**Files and tags.**
- The storage service's root files are the `storage_` family (D-REPO-10). Files that need `ServiceHost` carry
  `!sidecar_http && !sidecar_page && !ios_extension` (ServiceHost's own tag; the page leg is retagged at M13a); the
  dial side (`storage_dial*.go`) and the store handle (`sidecar_store_handle.go`) build on every leg but
  ios_extension, so the page Worker can dial at M13a (D-SOCK-18). `storage_engines_none.go` declares
  `SidecarStorageEngines` where ServiceHost does not exist.
- The cloud wizard is the `cloud_` family (D-REPO-11), `!ios_extension && !sidecar_http && !sidecar_page`, with
  `cli/cloud_boot.go`.
- `sidecar/settings_storage.go` holds `SidecarStorageSettings` and its sub-objects; after storage-service it is a
  shared list (tracks add fields and keep both sides' at track-sync).

**The service and its backend.**
- `SidecarConnectSettings.StorageEngines SidecarStorageEngines` (`func(host *ServiceHost) (evs, gkm HttpEngine, err
  error)`) and `SidecarConnectSettings.StorageFs StorageFs`; cli's `urStorageEngines` calls `evsservice.NewLocalEvs`
  and `gkmservice.NewLocalGkm`.
- `OpenStorageBackend(fs, directory, clock, settings)`: clusters `local` and `local-segments`; `.BlobStore()`,
  `.ByteCount()`, `.ListObjects(ctx, after, limit)` (key, size, SHA-256), `.WriteControl`, `.ReadControl`. Beside the
  objects: `format`, `lock`, `.tmp/`, `sequence` and `migrate/` (question storage-plan-store-layout-files).
- `OpenStorageService(*StorageServiceArgs)`; `StorageService.Mount(pattern, access StorageRouteAccess, handler)`,
  `DialStream(ctx, peer, kind)`, `Transport(peer)`, `Status()`, `SetCap(int64)`, `Push()`, `BeginInbound(migrationId)`,
  `ExportSnapshot(ctx)`; `StorageStoreDirectoryName(networkId, genesisSha256)` gives `<network_id>-<g8>`.
- `StoragePeer{NetworkId, ClientId, SidecarId Id; IdentityPublicKey []byte; Class StoragePeerClass; Position uint64;
  InProcess bool}`, classes `StoragePeerAdmitted`, `StoragePeerUnadmitted`, `StoragePeerMemberDevice`,
  `StoragePeerPaired`; `WithStoragePeer`, `StoragePeerOf`, `StoragePeerClassifier`.
- Route access: `StorageRouteScoped` (evs and gkm, admitted, by scopes), `StorageRoutePreAdmission` (the log's routes and
  a member's recovery wraps), `StorageRoutePairing` (`POST /evs/v1/store/pair`), `StorageRoutePairedMail`
  (`/mail/v1/remote/`); anything unlisted 404. The Sidecar's own handlers (pairing, remote mail) are mounted, never
  the keyless service's.
- The stream: `StoreOpen{version 1, kind}` in protocol/storage.proto, kind 1 HTTP/1.1, kind 2 hints (PushReset parts
  until complete, then PushHints, each behind a u32be length).
- The holder's host: `StorageMemory` (a `sidecar.Redis` running the root's `RedisTwin`s), `StorageQuota` (with
  `StorageLimitsSource` and `StorageCapSource`), `StorageHintRouter` (its Push), `NewLocalWriteOrder`,
  `QuotaLimitKeyStoreCap = "store_cap"`, `QuotaLimitKeyStoreDisk = "store_disk"`.

**The log.** `NewConfigSequencer(cluster BlobCluster, *ConfigSequencerSettings, *ConfigSequencerHooks)`;
`ConfigLogRoutes`, `ConfigLogCaller`; `AdoptConfigUploads`, `VerifyConfigHandoff`, `(*ConfigLog).VerifyContinuation`;
refusal codes `config_refused`, `config_tip_moved`, `config_unadmitted`, `local_store`, `local_store_moved {holder}`,
`restore_required`, `unavailable`; `ConfigState.StoreIndexer()`, `ConfigIndexer.Store`, `configRowPaired`,
`HeadCheckPeer.OtherStore`. Server: `model.NetworkLogLocal(ctx, id) (local, inGrace bool, err)`, `POST
/network/config/adopt {genesis?, entries, rows, config_pushes}`, `remove-client {client_id | signed}`.

**The device.** `SidecarStorageState` exactly as §5.4 writes it; `SidecarEventStorage = "storage"`;
`Sidecar.StorageStatus()`, `StorageMode()` (hosted, network, island), `StorageChanged()`,
`RegisterStorageStatusSource`; `storage.state` at `net/<n>/storage/storage.state`. Control methods, plain:
`storage.status`, `storage.migrations`, `storage.export`, `storage.pairings`, `storage.cache`; Confirm:
`storage.cap`, `storage.import`, `storage.migrate`, `storage.pause`, `storage.resume`, `storage.designate`,
`storage.pair` and `storage.unpair` (each with `.begin` and `.finish` for a remote app's presence key). Refusal codes
`STORAGE_REFUSED`, `STORAGE_NOT_DRIVER`, `STORAGE_CLASH_OPEN`, `STORAGE_NO_ROOM`, `STORAGE_EXPORT_INVALID`,
`STORAGE_FOLDER`, `STORAGE_PAIR_OFFLINE`, `STORAGE_PAIR_MISMATCH`.

**The current store.** `StorageStoreRef{Mode, HolderId, GenesisSha256, Name}`, `StorageStoreHandle` with `Evs()`,
`Gkm()`, `Log()`, `StorageEndpoint{Url, Transport, Token, ForgetToken, GrantedToken, PeerAuthenticated}`;
`Sidecar.CurrentStore()`, `StoreHandle(ref)`, `AddStoreListener`. Away from the holder: `ErrEvsHolderOffline`,
`*EvsHolderOfflineError{HolderId, Holder, Since}` (code `EVS_HOLDER_OFFLINE`), `EvsReadArgs.NoWait`,
`EvsWriteResult.Queued{QueueId, Count}`, `EvsClient.QueueLookup`, `QueueStatus`, `SetKeepOffline`.

**Sockets.** `SocketStoreName = "evs/store"`, marks `network` and `island`, protocol `evs-store` version 1;
`SocketRegistrationClaim.store_genesis = 7`; JSON `SocketRegistration.StoreGenesis`, `SocketFindArgs.Holder`,
`SocketListenersArgs{name, name_token, cursor}`, `SocketListenersResult{listeners, cursor, error}`,
`SocketListenersEntry{listener_client_id, sidecar_id, listen_id, protocol, version, alpn, app_mode, store_genesis,
serving, draining, claim}`; `Sidecar.ListSocketListeners(ctx, address)`, daemon `socket.listeners`, `ur socket
listeners`; `Sidecar.DialStoreHolder(ctx, *StorageHolder{SidecarId, Mark, StoreGenesis}, kind)`,
`NewStorageTransport` (base URL `http://evs-store.invalid`), `StorageHolderLink`, `ErrStorageHolderOffline`,
`DialPinned`; `SubprotocolPeerIdentity.Restricted`, `SubprotocolEnv.RestrictedSessions`,
`Sidecar.SetRestrictedSessions`, `StreamListenOptions{AcceptsRestricted}`; `POST /sidecar/hint {hints: [{sidecar_id,
topic, version, kind}]}`.

**Migration and export.** `Sidecar.StorageMigrations() *StorageMigrationEngine` (`List`, `Start`, `Resolve`, `Pause`,
`Resume`, `Review`, `ApproveReview`, `Pending`), reasons designated, upgrade, downgrade, lapse, store_moved,
store_removed, holder_stopped, holder_lost, import; states pending, clash, running, paused, done, failed;
`StorageClashChoice` keep-both, merge, skip; `RegisterStorageMerge(kind, fn)`, `RegisterStorageMigrationHook(kind,
hooks)`; the merge-only ref `ur/<sidecar_id>/merge/<migration_id>`; `Sidecar.StorageExport`, `StorageImport`,
`StorageFolder`, `NewStorageDirFolder`; evs routes `POST .../migrate`, `GET .../objects`, `POST .../move`, `GET
/evs/v1/store/objects`, `GET /evs/v1/store/object/<key>`; gkm `POST /gkm/repos/<id>/migrate`.

**Pairing and the bridge.** `PairingNumber(networkId, keyA, keyB)`; `Sidecar.IslandPairings`, `OpenIslandPairing`,
`StartIslandPairing`, `ConfirmIslandPairing`, `UnpairIsland`, `PairedPeers() []PairedPeer`, `PairReach{Address,
Derivation, Routes, Sockets, Meets}`; route forms offer, confirm, cancel, unpair, reach as JSON;
`Sidecar.FilePairedAdmission` (held, section 9); `CommunityBridgeBlock`, `CommunityBridgeAddress`,
`CommunityBridgeDerivationOf`, `bridgeAddressPolicy`, `BridgeCompileLocal.PairedPeers`.

**Mail and MCP.** `MailRemoteRoutePrefix = "/mail/v1/remote/"`, `MailPlace`, `MailOnReceiverError` (code
`MAIL_ON_RECEIVER`), alarms `listed` and `not_holder`, `MailCommunitySettings`, `MailRemoteSettings`,
`MailRemoteSendMode` (`receiver_outbox`, `paired_proves`) and `mailRemoteSendModeFor`; the sdk's `SidecarMailPlace`;
MCP's envelope `offline {holder, since}`, `queued {queue_id, count}` and `base_queue_id`; `SidecarEffectHolder`.

**Quota and graces.** `QuotaLimits.GraceKind` (`lapse`, `chosen`, omitted outside a grace), `QuotaLimits.GraceEndTime`,
`QuotaGrace{Kind, EndTime, Refusal, MailRefusal}`, `QuotaOverLimit.GraceNetworks`; `network_quota_state.grace_kind`
and `grace_end_time`; `DowngradeGraceSettings`, the gate `downgrade_grace` (observe, warn, on), the task
`quota_downgrade_grace_pass`, the evs job `quota.downgrade_grace_delete`, the template `storage_grace_warning`, and the
D-QUOTA-18 seam `controller.MarketEndReason` and `ReadNetworkFallEndReason`.

**The cloud.** `CloudAdapter`, `CloudSettings`, `CloudInviteMinter`, `SidecarSigningKeyStore`, console lines
`ur-cloud-v1 boot sidecar_id=<hex> safety=<digits>` and `ur-cloud-v1 evidence <i>/<n> <base64url>`, daemon methods
`cloud.clouds|plan|status|sign_in_begin|sign_in_end|create|start|stop|resize|delete|share`, provider codes 9 `gcp` and
10 `aws`, `EnclaveBootstrap.cloud = 9`, sdk `SidecarCloudSetup` and `SidecarCloudKeyHost`.

**Tests.** `PrivacyClassStore`, `PrivacyClassExport`, `PrivacyClassVolume`, `PrivacyClassBackup`;
`heapprobe.Run(t, name, fn, limit)`; `Net.Store(holder) *LocalStore`, `LocalStore.Objects()`, `Net.SetTier`,
`Net.AddCloud`, `FakeCloud.Calls`; `SIDECAR_STORE_BACKEND=local`. Ledger ids (question storage-plan-task-ids):
EVS1-M2-51, EVS1-M2-52, TEAM-M2-22, EVS1-M5-01 and ENC-M8-01.

## 4. Tracks

**Order.** Every track comes after design-merge-814; every server track after main-merge-server. No file is in two
tracks unless one is after the other, but for the shared lists each track names (wire_lock.json,
design_unfenced_test.go, settings_storage.go, the fault gates' registration files, barriers.txt, bringyour.yml and
server's route tables and migrations file), where both sides' entries are kept at track-sync. In-flight holders of a
track's files (busy on 2026-12-01) are in its after list.

```text
M2 sidecar   T1 wire, T2 harness, T3 backend, T4 memory (T5 engine-local after it), T6 host, T7 log-sequencer: in parallel
             T8 auth-reserve (after T7 and enc-m14-01, team-create-in-place, cacl-m14-01)
             T9 service (T3-T7) - T10 caps - T11 conformance
                       \- T12 daemon-core - T13 current-store - T14 island-genesis - T17 bridge-derive
             T15 community-gates (T7) - T16 revoke-at-api (T14)
             T18 migrate-routes (T1, T5) - T19 migrate-engine (T13, T14) - T20 keys - T21 clash - T22 export-import
                                                                               \- T23 daemon-migrate (T12, T22)
             T24 memory-probes (Blobs commit), T25 record-v3-read (safe-m13-10, Blobs commit)
M2 server    (main-merge-server) T26 tiers - T27 grace-evs, T28 grace-pass - T29 grace-delete - T30 grace-monitor
             T31 log-server (T7) - T32 log-adopt-server - T33 community-api - T34 community-abuse
M5           T35 restricted-session, T36 sockets-gate - T37 listeners-list - T38 socket-service - T39 socket - T40 hints
             T41 listeners-warp, T42 sockets-server (server), T43 current-remote - T44 network-store
             T45 cache - T46 queue (EVS1-M5-01, S14) - T47 record-community, T48 moves
             T49 headcheck, T50 pair-route - T51 bridge-paired, T52 mcp-community, T53 community-tls - T54 names,
             T55 edge-login (server), T56 compute-history, T57 compute-agents
M7           T58 mail-receiver - T59 mail-merge-grace - T60 mail-remote
M8           T61 storage-sdk, T62 sdk-vpn, T63 mail-remote-apps, T64 hints-wake
             T65 cloud-engine - T66 gcp, T67 aws, T68 boot - T69 share-revoke, T70 attest - T71 enclave-provider
             T72 images, T73 cloud-sdk, T74 cloud-e2e, T75 cloud-t3
M9           T76 mail-outbox - T77 mail-remote-send
later        T78 grace-team (M6), T79 compute-broker, T80 listeners-community (M13a), T81 compute-programs (M13a),
             T82 fault-catalog (only if design-merge-814 left rows)
```

**Lanes.** Six lanes run compute and fixes now. The plan's first wave can take T1 to T7 in parallel (seven sidecar
tracks with disjoint files), T8 once enc-m14-01, team-create-in-place and cacl-m14-01 land, then T9. The server wave (T26 to T34) needs
main-merge-server and can run beside the M2 sidecar chain. M5's sockets chain (T35 to T42) needs only T1, T9, T12 and
T15 of M2, so it can start once those land.

**The table.** "After" names plan tracks by number; external tracks are named; each track's section gives the reason.

| T | Track | Repos | Milestone | After (plan tracks; others in the track's section) | Files |
|---|---|---|---|---|---|
| T7 | `storage-log-sequencer` | sidecar | M2 | -; design-merge-814 | 16 |
| T8 | `storage-auth-reserve` | sidecar | M2 | T7; design-merge-814, enc-m14-01, team-create-in-place, cacl-m14-01 | 13 |
| T9 | `storage-service` | sidecar | M2 | T3, T4, T5, T6, T7; prog-m13-01 | 19 |
| T10 | `storage-caps` | sidecar | M2 | T9 | 4 |
| T11 | `storage-conformance` | sidecar | M2 | T9, T10 | 10 |
| T12 | `storage-daemon-core` | sidecar | M2 | T9 | 20 |
| T13 | `storage-current-store` | sidecar | M2 | T12, T7 | 21 |
| T14 | `storage-island-genesis` | sidecar | M2 | T13 | 8 |
| T15 | `storage-community-gates` | sidecar | M2 | T7; cacl-m14-01 | 10 |
| T16 | `storage-revoke-at-api` | sidecar | M2 | T14, T15 | 6 |
| T17 | `storage-bridge-derive` | sidecar | M2 | T14, T13 | 10 |
| T18 | `storage-migrate-routes` | sidecar connect | M2 | T1, T5; cacl-m14-01, outbound-answer-links, tls-signin-charge-api | 24 |
| T19 | `storage-migrate-engine` | sidecar | M2 | T13, T18, T14, T7 | 22 |
| T20 | `storage-migrate-keys` | sidecar | M2 | T19; cacl-m14-01 | 15 |
| T21 | `storage-migrate-clash` | sidecar | M2 | T20 | 14 |
| T22 | `storage-export-import` | sidecar | M2 | T1, T18, T19, T2 | 15 |
| T23 | `storage-daemon-migrate` | sidecar | M2 | T12, T21, T22 | 8 |
| T24 | `storage-memory-probes` | sidecar | M2 | T9, T13, T2 | 3 |
| T25 | `storage-record-v3-read` | sidecar | M3 | -; safe-m13-10, design-merge-814 | 12 |
| T26 | `storage-tiers-server` | operator-core server sidecar config connect | M2 | T12; main-merge-server, design-merge-814, team-create-in-place, tls-signin-issuer, tls-signin-charge-api, outbound-answer-links | 20 |
| T27 | `storage-grace-evs` | sidecar | M2 | T26, T18; design-merge-814 | 9 |
| T28 | `storage-grace-pass` | server config | M2 | T26; main-merge-server, design-merge-814 | 22 |
| T29 | `storage-grace-delete` | server sidecar | M2 | T28 | 11 |
| T30 | `storage-grace-monitor` | server | M2 | T28; gamma-m12-12 | 5 |
| T31 | `storage-log-server` | server | M2 | T7; main-merge-server | 14 |
| T32 | `storage-log-adopt-server` | server connect | M2 | T31, T26; outbound-answer-links, tls-signin-charge-api | 10 |
| T33 | `storage-community-api` | server connect | M2 | T32, T28, T29 | 13 |
| T34 | `storage-community-abuse` | server | M2 | T33; main-merge-server, design-merge-814 | 2 |
| T35 | `storage-restricted-session` | sidecar | M5 | T1, T12 | 12 |
| T36 | `storage-sockets-gate` | sidecar | M5 | T15, T1 | 7 |
| T37 | `storage-listeners-list` | sidecar connect | M5 | T1, T36; outbound-answer-links, tls-signin-charge-api | 20 |
| T38 | `storage-socket-service` | sidecar | M5 | T37, T36; prog-m13-17 | 11 |
| T39 | `storage-socket` | sidecar | M5 | T1, T35, T38, T9; prog-m13-16 | 18 |
| T40 | `storage-socket-hints` | sidecar | M5 | T39, T9 | 8 |
| T41 | `storage-listeners-warp` | warp | M5 | T37; tls-signin-tlsedge-host | 2 |
| T42 | `storage-sockets-server` | server | M5 | T36, T37, T38; main-merge-server | 6 |
| T43 | `storage-current-remote` | sidecar | M5 | T13, T39, T37, T40 | 10 |
| T44 | `storage-network-store` | sidecar | M5 | T43, T8, T12; enc-m14-24 | 9 |
| T45 | `storage-cache` | sidecar | M5 | T43, T10, T20 | 13 |
| T46 | `storage-queue` | sidecar | M5 | T45, T21, T16 | 21 |
| T47 | `storage-record-community` | sidecar | M2 | T21, T46, T25 | 10 |
| T48 | `storage-moves` | sidecar | M5 | T46, T44, T22, T23 | 11 |
| T49 | `storage-headcheck-community` | sidecar | M5 | T35, T8, T39, T43 | 9 |
| T50 | `storage-pair-route` | sidecar | M5 | T12, T17, T8, T39, T37, T35, T16 | 19 |
| T51 | `storage-bridge-paired` | sidecar | M5 | T50, T17 | 6 |
| T52 | `storage-mcp-community` | sidecar | M5 | T46, T50, T12 | 13 |
| T53 | `storage-community-tls` | sidecar server | M5 | T36, T38, T39, T42; prog-m13-17 | 13 |
| T54 | `storage-community-names` | server | M5 | T34, T53; prog-m13-18, tls-signin-issuer | 7 |
| T55 | `storage-community-edge-login` | server | M5 | T33; tls-signin-issuer, tls-signin-charge-api, prog-m13-18 | 3 |
| T56 | `storage-compute-history` | sidecar | M5 | T46, T12; prog-m13-03 | 6 |
| T57 | `storage-compute-agents` | sidecar | M5 | T21; skill-m13-02, harn-m14-03 | 4 |
| T58 | `storage-mail-receiver` | sidecar | M7 | T39, T37, T46, T21, T52 | 19 |
| T59 | `storage-mail-merge-grace` | sidecar | M7 | T58, T21, T27; mail-archive-label | 15 |
| T60 | `storage-mail-remote` | sidecar | M7 | T58, T50, T39, T52, T59 | 19 |
| T61 | `storage-sdk` | sdk sidecar | M8 | T23, T50, T46, T44; csurf-m14-01, prog-m13-04, tls-signin-sdk | 21 |
| T62 | `storage-sdk-vpn` | sidecar sdk | M8 | T12, T50, T51, T16; lstn-m13-14 | 8 |
| T63 | `storage-mail-remote-apps` | sidecar sdk | M8 | T60, T61; sdk-mail-read, mailcal-m13-10, mail-archive-label | 12 |
| T64 | `storage-hints-wake` | sidecar server connect | M8 | T40; main-merge-server, outbound-answer-links, tls-signin-charge-api | 13 |
| T76 | `storage-mail-outbox` | sidecar | M9 | T60, T46, T59 | 13 |
| T77 | `storage-mail-remote-send` | sidecar | M9 | T76, T63 | 9 |
| T78 | `storage-grace-team` | server sidecar | M6 | T29, T28 | 3 |
| T79 | `storage-compute-broker` | sidecar server | M12a's surfaces on Community | T15, T33; gamma-m12-09, main-merge-server, outbound-answer-links, tls-signin-charge-api | 9 |
| T80 | `storage-listeners-community` | sidecar sdk | M13a | T35, T50, T51; lstn-m13-12, lstn-m13-14 | 12 |
| T81 | `storage-compute-programs` | sidecar sdk | M13a | T46; prog-m13-01, prog-m13-11, prog-m13-15, prog-m13-16, prog-m14-01 | 2 |

### T7 `storage-log-sequencer`

**Repos.** sidecar. **Milestone.** M2.

**After.** design-merge-814.

**Builds.** One authorization-log sequencer for api and every Community holder: the core of server's
ConfigLogSequencer moved into a sidecar root file over any BlobCluster, with sidecartest's FakeApi and (after
storage-log-server) server's model wrapping it, plus the adoption checks a handoff, an upgrade, a downgrade's
continuation and a renewal's hand-back share, and the log's routes for a holder.

DESIGN: §7.9's routes, statement, base, tick, uncertain, read, tip, handoff, upgrade, downgrade, merge and site-loss
rows, D-REPO-10's `storage_` family, D-TEAM-34, D-TEAM-36, D-TEAM-39, D-EVS-74's log row, D-TEST-19, FI-34.

**Files** (16).
- Change:
  `sidecar/sidecartest/fake_api_config.go`, `sidecar/sidecartest/store_config_log.go`,
  `sidecar/sidecartest/store_suites.go`, `sidecar/sidecartest/suite_admission.go`,
  `sidecar/sidecartest/fake_api_test.go`, `sidecar/testdata/barriers.txt`
- Create:
  `sidecar/storage_log.go`, `sidecar/storage_log_limits.go`, `sidecar/storage_log_adopt.go`,
  `sidecar/storage_log_retain.go`, `sidecar/storage_log_routes.go`, `sidecar/storage_log_test.go`,
  `sidecar/storage_log_limits_test.go`, `sidecar/storage_log_adopt_test.go`, `sidecar/storage_log_routes_test.go`,
  `sidecar/sidecartest/store_config_adopt.go`

**What the code must do.**
- `sidecar.NewConfigSequencer(cluster BlobCluster, *ConfigSequencerSettings, *ConfigSequencerHooks)` (`//go:build
  !sidecar_http && !ios_extension`): api's statement, base, tick, uncertain, read and tip rows moved from
  server/model/config_log_model.go, one loop, one 412-and-unknown resolution by reading the key back, one per-network
  verifier cache bounded by `NetworkCount`, barriers `config_sequencer.verified`, `put.before`, `put.after` and
  `appended`. Methods: `AppendStatement`, `AppendBase`, `AppendTick`, `Read`, `ReadRows`, `Tip`, `State`, `Admitted`,
  `WriteRun` (create-once, equal bytes counting as done), `Restore`, `Retain`, `Forget`, and `WithNetwork(ctx, id,
  fn)` for host code that reads the verifier under the lock.
- `ConfigSequencerHooks`, each nil-safe: `PutContext` and `Wrote` (api's write budget), `CheckStatement` and
  `CheckTick` (team tier, config_admissions, the activation cap), `Limiter`, `Intent` and `Landed` ({acl_}e, hints and
  effects at api; the store's team positions and activation timers at a holder), `Answered` (network_acl_head,
  BaseLanded), and `Moved(networkId) (holder Id, moved bool)`: api answers `local_store`, a source holder `409
  local_store_moved {holder}` (D-TEAM-36).
- `storage_log_limits.go`: the exempt types and the repeat-revocation rule, `ConfigRevokeReasonStrength` with
  `unpaired` below lost and removed (section 8), `ConfigAdmissionCount` and `ConfigStatementAdmits` moved from server,
  and `ConfigSequencerMemoryLimiter`: GCRA and day counts in memory from QuotaLimits'
  `config_statements_per_min|burst|per_day`, `config_bases_per_min|per_day` and `config_admissions`, refusing only
  while `Enforced` (§7.9's limits on Community).
- `storage_log_adopt.go`: `AdoptConfigUploads` (site loss's two-member rule, one member's devices sufficing where the
  run admits uploaders of one member only), `VerifyConfigHandoff(genesis, entries, rows, configPushes)` (the run
  checked as a new device at its newest base, every chain, signature and signer rule from its first base, head descent
  from C_0; one function for api's upgrade, a holder's handoff destination and a downgrade's destination) and
  `(*ConfigLog).VerifyContinuation` for a renewal's hand-back past a tip; restore mode (D-TEAM-39): a statement pinned
  past the tip puts the network in `restoring`, appends answering `restore_required` until `Restore` adopts and
  writes.
- `storage_log_routes.go`: `ConfigLogRoutes` (`ReadConfigProjection`, `PostConfigDelta`, `PostConfigProjection`,
  `PostConfigReseed`) with api's bodies and codes, the caller rule over `ConfigLogCaller{SidecarId, IdentityPublicKey,
  InProcess}` (an admitted standing caller every route; an unadmitted one the reads with the Genesis, a
  recovery-signed statement or a SidecarAdmit of its own identity key; a bit-5 caller none), and
  `NewConfigSequencerClient`, the in-process client with no token.
- FakeApi delegates to the core, keeping `SequenceAnyway`, `DropEntry` and its barriers through hooks; new store-suite
  cases sit behind an optional interface so server's old copy stays green until storage-log-server;
  `RunConfigLogAdoptSuite` is new; the admission suite takes a `ConfigSequencerAdmission` adapter so its rows run with
  a holder as sequencer (D-TEST-19's tier rule).

**Tests.**
- Commands: `cd sidecar && lowgo test -tags sidecar_testhooks -count=1 . -run
  'ConfigSequencer|ConfigAdopt|ConfigRevokeReason|ConfigAdmissionCount'`
- Commands: `lowgo test -tags sidecar_testhooks -count=1 ./sidecartest/ -run
  'ConfigLogStoreSuite|ConfigLogAdopt|FakeApiPasses|AdmissionRows'` and `(cd check && lowgo test -tags sidecar_check
  -run Barrier .)`, then landcheck
- They prove: The store suite on FakeApi and on a bare core over FakeBlobs; `RunConfigLogAdoptSuite` (FS-135 and
  FS-136's log clauses: a log not chaining from its Genesis, a forged entry, a fork from a pin and a Genesis no client
  signed refused; a kill between verify, proj/ and the cache then retry giving one adoption; the old holder refusing
  with `local_store_moved`); the admission rows with the core as sequencer; the memory limiter's refusals only while
  enforced
- Rows: FS-128, FS-135, FS-136, FI-34.
- Ledger task: TEAM-M2-22 (question storage-plan-task-ids).

**Shared lists.** sidecar/testdata/barriers.txt.

### T8 `storage-auth-reserve`

**Repos.** sidecar. **Milestone.** M2 (reader rules frozen with format 1; filed from M5).

**After.** design-merge-814, enc-m14-01, team-create-in-place, storage-log-sequencer, cacl-m14-01. Enc-m14-01 holds
config_admit.go, config_state.go and config_indexer.go; team-create-in-place holds config_authority.go; cacl-m14-01
holds acl_consent.go and config_leaves.go.

**Builds.** The readers of what M2 reserves (D-PHASE-15): capability bit 5 (paired) and bit 4 (persistent_disk),
revoke reason 5 (unpaired) and `IndexerSet.store`, so readers released at M2 judge what M5's writers file.

DESIGN: §7.9's pair, unpair, retire and Indexers rows, D-TEAM-35, D-TEAM-41, D-TEAM-42's reader clauses, D-ACL-29,
D-PHASE-15, D-ENC-19, FS-129's, FS-142's and FS-148's reader clauses.

**Files** (13).
- Change:
  `sidecar/config_admit.go`, `sidecar/config_state.go`, `sidecar/config_authority.go`, `sidecar/config_indexer.go`,
  `sidecar/acl_state.go`, `sidecar/acl_consent.go`, `sidecar/config_leaves.go`, `sidecar/gkm_holders.go`,
  `sidecar/sidecartest/suite_admission.go`, `sidecar/config_admit_test.go`, `sidecar/config_indexer_test.go`,
  `sidecar/config_leaves_test.go`
- Create:
  `sidecar/acl_paired_test.go`

**What the code must do.**
- Bit 5 known: `configRowPaired`; `configRowMemberDevice` and `configRowSigner` leave bit 5 out, so a paired device is
  no signer, counts toward no k of n, gives no consent, holds no leaf and is no key holder.
- `acl_state.go`: a class for bit 5 taking the member's atoms for dial, route, ssh and `listener:` rules alone, with
  no kind default, grant, share, deposit or evs right (D-ACL-29), and nothing once a standing `IndexerSet.store`
  exists (the retire row). `acl_eval.go` is not touched (cacl-m14-01 holds it).
- Bit 4 refused on an admission that is neither bit 3's nor under `tag:enclave-<id>`; bit 4 rides the `enclaves`
  feature's hold, bit 5 has no feature, so bit 5's rules are in M2's readers.
- `SidecarRevoke{unpaired}` read as removed, rotating nothing. A same-sidecar_id replacement (bit 5 to full at a join,
  full to bit 5 at a removal) and the lift of an `unpaired` revocation by a later bit-5 admission are refused alike by
  every verifier until questions storage-plan-paired-row-reason and storage-plan-same-id-readmission are answered;
  nothing files them before M5.
- `IndexerSet.store` verdicts on every tier (readers know no tier): an Owner's device at network scope; the subject
  not ephemeral, read_only or bit 3, and an indexer enclave only with bit 4; a store-only designation valid with no
  services; the apply copies it into `IndexerRow.store`; `ConfigIndexer.Store` and `ConfigState.StoreIndexer()` (the
  earliest standing). "Ignored on Pro and Team" means it is honored only on Community.

**Tests.**
- Commands: `cd sidecar && lowgo test -tags sidecar_testhooks -count=1 . -run
  'Paired|PersistentDisk|Unpaired|IndexerStore|Leaves|KeyHolders'`, then landcheck
- They prove: Admission rows: a bit-5 device gets no key, gkm delivery, leaf, k-of-n count, kind default or grant and
  passes reach rules (FS-148's config clauses); store designations naming an ephemeral, read_only or bit-3 sidecar, or
  an indexer enclave without bit 4, refused (FS-129's and FS-142's reader clauses); unpaired rotates nothing; the
  replacements and lift refused while their questions are open
- Rows: FS-129, FS-142, FS-148.

### T9 `storage-service`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-backend, storage-memory, storage-engine-local, storage-host, storage-log-sequencer, prog-m13-01.
Prog-m13-01 holds settings.go.

**Builds.** The storage service (D-CORE-21's engine half, D-REPO-10): one store's service on a directory, evs and gkm
injected through `SidecarConnectSettings.StorageEngines`, the log core mounted, served in process over the StoreOpen
stream, with its status route and settings.

DESIGN: §4.5's `storage_` family and layering, D-REPO-10, §5.4's Storage settings and component, D-CORE-21, D-CORE-24,
§11.13.1's layout, runs and status rows, D-EVS-72, D-EVS-74.

**Files** (19).
- Change:
  `sidecar/settings.go`, `sidecar/settings_connect.go`, `sidecar/check/testdata/ios_extension_leg.txt`,
  `sidecar/check/layering_test.go`, `sidecar/check/legs_test.go`, `sidecar/check/planted_layering_test.go`,
  `sidecar/cli/cmd_daemon.go`, `sidecar/testdata/barriers.txt`
- Create:
  `sidecar/settings_storage.go`, `sidecar/storage_engines.go`, `sidecar/storage_engines_none.go`,
  `sidecar/storage_service.go`, `sidecar/storage_stream.go`, `sidecar/storage_service_status.go`,
  `sidecar/storage_service_ext_test.go`, `sidecar/storage_stream_ext_test.go`, `sidecar/storage_stream_fuzz_test.go`,
  `sidecar/cli/storage_engines.go`, `sidecar/cli/storage_engines_test.go`

**What the code must do.**
- `settings_storage.go`: `SidecarStorageSettings` with every field §5.4 names and the defaults D-CORE-24 sets
  (CapByteCount 0 and CacheByteCount, both `settings:"zero"`, 2 GiB caches on app hosts and js legs, unbounded on
  daemons; ReserveByteCount 1 GiB; MemoryByteCount; StreamCount 4; StreamIdleTimeout 60 s; ListenStreamCount 1,024;
  HolderRetryInterval 30 s and HolderRetryMaxInterval 10 min; OsBackup), plus the sub-objects later tracks fill
  (`Hints`, `Pairing`, `Migrate`, `Cache`, `Queue`), each with its design default; `SidecarSettings.Storage`. This
  file is a shared list after this track: later tracks add their fields and keep both sides' at track-sync.
- `SidecarConnectSettings.StorageEngines SidecarStorageEngines` (`func(host *ServiceHost) (evs, gkm HttpEngine, err
  error)`, which may set `host.Budget`) and `StorageFs` (nil meaning the OS file system under `<state>/store/`);
  `storage_engines_none.go` declares the type on `ios_extension || sidecar_page`, where ServiceHost does not exist;
  `cli/storage_engines.go`'s `urStorageEngines` calls `evsservice.NewLocalEvs` (ShredGroup `gkmservice.ShredGroup`,
  DropVerifier `dropverify.Verify`) and `gkmservice.NewLocalGkm`, and cmd_daemon sets it. check allows evsservice,
  evsservice/dropverify and gkmservice only from `cli/storage_engines.go` on the cli legs, the planted cases kept.
- `OpenStorageService(*StorageServiceArgs)`: after Unlock it locks, checks the format, sweeps temp files, rebuilds
  soft state as after a Redis loss and calls a hook that resumes `migrate/`; fills the ServiceHost from
  storage-backend, storage-memory and storage-host; mounts `/evs/v1/*` to evs, `/gkm/*` to gkm, `/network/config/*` to
  the log core's `ConfigLogRoutes`, and `/evs/v1/store/*` to the service; `StorageService.Mount(pattern, access,
  handler)` takes the Sidecar's own routes (pairing, remote mail) with a `StorageRouteAccess`; a second store at
  `StorageStoreDirectoryName(networkId, genesisSha256)` (`<network_id>-<g8>`) while a migration runs; close lets
  pushes in flight commit or fail, then fsyncs; on app hosts jobs run only while the app is open.
- `storage_stream.go`: the StoreOpen header (version 1, kind 1 http, kind 2 hints); kind 1 serves HTTP/1.1 over the
  conn through one `http.Server` whose ConnContext attaches the peer, Authorization and Cookie stripped; kind 2 writes
  a PushReset then PushHints behind u32be lengths; `StorageService.DialStream(ctx, peer, kind)` answers a `net.Pipe`
  end for in-process callers and `StorageService.Transport(peer)` an `http.RoundTripper` over it, so an island's own
  Sidecar reaches its service with no token.
- `storage_service_status.go`: GET /evs/v1/store/status (`EvsStoreStatus`), which any sidecar the store admits may
  ask, and `StorageService.Status()` feeding §5.4's `SidecarStorageState` (StoreBytes, CapBytes, DiskBytes, FreeBytes,
  Full, Migrations).

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run 'StorageService|StorageStream' && (cd
  cli && lowgo test -count=1 -run StorageEngines .) && (cd check && lowgo test -tags sidecar_check -run
  'Layering|Legs|IosExtension|Barrier' .)`, then landcheck (it reaches cli: run cli's tests too)
- They prove: Two engines on a FakeFs through `DialStream`: a push, a read and a hint end to end; a second store
  beside the first; the StoreOpen fuzz target; the extension and page legs compile; the check rules
- Rows: FS-127, FS-128.

**Shared lists.** sidecar/testdata/barriers.txt, check's legs table and ios_extension_leg.txt; settings_storage.go
from here on.

### T10 `storage-caps`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-service.

**Builds.** A held store's cap and disk reserve (D-EVS-75): payload refused at the cap or within the reserve,
maintenance, erasure and config pushes passing, nothing deleted by a lowered cap.

DESIGN: §11.13.1's cap and refusal rows, D-EVS-75, D-QUOTA-16, §20.7's local stores row, FS-131.

**Files** (4).
- Create:
  `sidecar/storage_cap.go`, `sidecar/storage_cap_ext_test.go`, `sidecar/sidecartest/fault/fs131.go`,
  `sidecar/sidecartest/fault/fs131_test.go`

**What the code must do.**
- The store's bytes are its files' sizes, summed on each write and delete and recounted by a nightly walk run as a
  local task; the cap comes from settings and storage.state; `SetCap` deletes nothing; the reserve
  `Storage.ReserveByteCount` against statfs sampled on an interval less the bytes written since.
- The cap source answers `QuotaRefusal{store_cap | store_disk, limit, used, upgrade false}` under the status code
  question storage-plan-cap-status-code settles (recommended 403 QUOTA_LIMIT, recorded as FS-113's refusals are); what
  passes: maintenance, CUT, a DROP with no upload, cancel, config and mailcfg, the log, deletions, a migration's reads
  and frees, and CLOSURE with `?closure=1` within the rekey bound with no allowance or pacing; Community only; `Full`
  feeds the status.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'StorageCap|Fs131'`, then landcheck
- They prove: FS-131 whole (FI-2, FI-31): each maintenance kind and a CLOSURE pass at the exact cap, a 1-byte push and
  a segment-naming maintenance push refused, a lowered cap deletes nothing, `none` lifts it at once, ENOSPC commits
  nothing and the store opens intact, no api count names the network; the twin under the cap
- Rows: FS-131.

### T11 `storage-conformance`

**Repos.** sidecar. **Milestone.** M2 (FS-127's network-store case at M5).

**After.** storage-service, storage-caps.

**Builds.** The hosted store's suites run unchanged on the local backend (D-TEST-19), and FS-127's crash schedule on a
holder.

DESIGN: §22.4's local stores, D-TEST-19, FS-127, FI-1, FI-2, FI-6, FI-15, FI-31.

**Files** (10).
- Change:
  `sidecar/sidecartest/fake_blobs.go`, `sidecar/sidecartest/fake_host.go`, `sidecar/sidecartest/net.go`,
  `sidecar/sidecartest/fault/evs_world.go`
- Create:
  `sidecar/sidecartest/local_store.go`, `sidecar/sidecartest/fault/evs_world_local.go`,
  `sidecar/sidecartest/fault/fs127.go`, `sidecar/sidecartest/fault/fs127_test.go`,
  `sidecar/sidecartest/fault/fi31.go`, `sidecar/sidecartest/fake_blobs_local_test.go`

**What the code must do.**
- FakeBlobs keeps its fault, count, dump and delay layer over a data engine that `SIDECAR_STORE_BACKEND=local` makes a
  local backend per cluster on one FakeFs; `Net.Store(holder) *LocalStore` and `LocalStore.Objects()` (§22.4);
  evs_world gains a local tier, one holder H.
- FS-127: H killed, and PowerLoss, at each write, sync and rename of a segment, slot, batch record, head and log page
  through a push, seal, fold, CONSUME and ERASE; restarted from its directory alone; soft state dropped; a second
  opener refused; GC killed mid-run deleting nothing a head names; FI-31's oracle bound by `fault.RegisterInvariant`,
  checking FI-1, FI-2, FI-6 and FI-15 after each step.

**Tests.**
- Commands: `cd sidecar && SIDECAR_STORE_BACKEND=local lowgo test -count=1 -tags sidecar_testhooks ./evsservice/...
  ./gkmservice/ ./sidecartest/fault/ && lowgo test -count=1 -tags sidecar_testhooks ./evsservice/... ./gkmservice/
  ./sidecartest/fault/`, then landcheck
- They prove: evsservice, gkmservice and sidecartest pass with and without `SIDECAR_STORE_BACKEND=local`; FS-127 at M2
  in process (its M5 case over `evs/store` is storage-socket's, its M10 purge and drop case later)
- Rows: FS-127, FI-31.
- Ledger task: EVS1-M2-51 (question storage-plan-task-ids).

### T12 `storage-daemon-core`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-service.

**Builds.** The Sidecar's `storage` component (D-CORE-21's device half) with its state, status, events and first
control methods: it opens the store this device holds at Unlock, before any client generation, so an island serves its
own Sidecar offline, and it owns the device's storage mode.

DESIGN: §5.4's Storage paragraph, Start and Stop, §5.8's storage.* methods, §5.9's storage.state, D-CORE-21,
D-CORE-22, D-CORE-24, §18.5's SidecarStorageState, FS-128's and FS-131's CLI clauses, FS-141's CLI cases.

**Files** (20).
- Change:
  `sidecar/sidecar_component.go`, `sidecar/sidecar_core.go`, `sidecar/sidecar_new_connect.go`,
  `sidecar/sidecar_types.go`, `sidecar/daemon_events.go`, `sidecar/cli/cmd_native_host.go`
- Create:
  `sidecar/storage_component.go`, `sidecar/storage_state.go`, `sidecar/storage_status.go`,
  `sidecar/storage_limits.go`, `sidecar/daemon_storage.go`, `sidecar/cli/cmd_storage.go`,
  `sidecar/cli/status_storage.go`, `sidecar/storage_component_test.go`, `sidecar/storage_state_test.go`,
  `sidecar/storage_status_test.go`, `sidecar/storage_limits_test.go`, `sidecar/daemon_storage_test.go`,
  `sidecar/cli/cmd_storage_test.go`, `sidecar/cli/status_storage_test.go`

**What the code must do.**
- `storage_component.go`: the component "storage", added when `Connect.StorageEngines` is set; an optional
  `SidecarStoreComponent{Opened(env), Locked()}` called on each Open transition before the first generation
  (`sidecar_core.go`); it opens `store/<network_id>/`, and `store/<network_id>-<g8>/` only while a migration's record
  says so, through `OpenStorageService`; at Close it drains, fsyncs and closes; while it holds the network store it
  takes `SidecarInstance.Hold()`, so a store indexer never auto-locks (§5.9's busy rule); an app or browser role holds
  only its island; `Sidecar.SetRestrictedSessions` is wired here (true on Community).
- `storage_limits.go`: a cached `SidecarApi.Limits` with a refresh interval (a settings field), the tier and the grace
  fields, implementing storage-host's `StorageLimitsSource`; `Sidecar.StorageMode() StorageMode` (hosted, network or
  island) from the tier and the store's verified config (a standing IndexerSet.store), the last known mode kept in
  storage.state for offline starts.
- `storage_state.go`: §5.9's sealed `storage.state` at `net/<n>/storage/storage.state` (the component may not take a
  file class's name, sidecar_component.go:98), holding the person's cap, cache choice, the phone backup switch and the
  last mode; a file that fails to open reads Failed, never Absent.
- `storage_status.go`: §5.4's `SidecarStorageState` exactly, assembled from `RegisterStorageStatusSource` sources so
  the service, engine, cache, queue, dialer, quota and cloud tracks fill their own fields without editing this file;
  `SidecarEvent{Kind: storage}` (`SidecarEventStorage`, `SidecarEvent.Storage`, `DaemonEvent.Storage`) raised at each
  change, coalesced, the queue count at most once a `StatusEventInterval`; `Sidecar.StorageStatus()` and
  `StorageChanged()`.
- Methods (D-CORE-22): `storage.status` plain; `storage.cache {bytes|none|default}` at once; `storage.cap
  {bytes|none}` Confirm; refusals answer `{refusal: {code, message}}` with the `STORAGE_` codes of section 3. CLI: `ur
  storage status` (the owner's sentence on where the data lives), `ur storage cap <size>|none` (y/N on /dev/tty, then
  confirmed), `ur storage cache <size>|none`, a size parser (B, KiB to TiB, KB to TB), and a storage line in `ur
  status`; `export`, `import` and `migrate` answer not built until storage-daemon-migrate; `nativeHostRelayedMethods`
  gains the plain methods, and the native host refuses the acts.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run 'TestStorage|TestDaemonStorage' && (cd
  cli && lowgo test -count=1 -tags sidecar_testhooks . -run 'TestUrStorage|TestUrStatusStorage|TestNativeHost')`, then
  landcheck
- They prove: Settings defaults and zero rules; the component opens at Unlock with no generation and closes with
  fsync; an app host refuses a network store; storage.state across a restart; event coalescing on a fake clock;
  `storage.cap` refused unconfirmed and from a hook; the CLI prompt with `testTty`; the native host's refusals
  (FS-128's `ur storage status` reading mode island with this device as holder, FS-131 through `ur storage cap`,
  FS-141's CLI part)
- Rows: FS-128, FS-131, FS-141.

**Shared lists.** sidecar/cli/cmd_native_host.go's nativeHostRelayedMethods (by append).

### T13 `storage-current-store`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-daemon-core, storage-log-sequencer.

**Builds.** The seam every client of a store uses (D-CORE-21): the device's evs, gkm and log clients reach the hosted
store with today's URLs and tokens on Pro and Team, and this device's own storage service in process, with no token,
on a Community island.

DESIGN: §5.4 (clients take a transport), §7.9's routes row, §11.13.1's runs, access and checks rows, D-CORE-21,
D-EVS-74, D-ARCH-5, I-7, FS-128.

**Files** (21).
- Change:
  `sidecar/evs_member_args.go`, `sidecar/gkm_upkeep.go`, `sidecar/evs_client.go`, `sidecar/evs_http.go`,
  `sidecar/gkm_api.go`, `sidecar/sidecar_config_follower.go`, `sidecar/identity_pending.go`, `sidecar/bridge_file.go`,
  `sidecar/config_writer.go`, `sidecar/config_client_reseed.go`, `sidecar/sidecar_config_bootstrap.go`,
  `sidecar/member_replica.go`, `sidecar/cli/daemon_clients.go`, `sidecar/evs_component.go`,
  `sidecar/sidecar_network_recovery.go`
- Create:
  `sidecar/sidecar_store_handle.go`, `sidecar/storage_current.go`, `sidecar/storage_log_client.go`,
  `sidecar/sidecar_store_handle_test.go`, `sidecar/storage_current_test.go`, `sidecar/storage_log_client_test.go`

**What the code must do.**
- `sidecar_store_handle.go` (every leg but ios_extension): `StorageStoreRef{Mode, HolderId, GenesisSha256, Name}`,
  `StorageStoreHandle` with `Evs()`, `Gkm()` and `Log()` endpoints (`StorageEndpoint{Url, Transport, Token,
  ForgetToken, GrantedToken, PeerAuthenticated}`), the hosted handle giving exactly today's values,
  `Sidecar.CurrentStore()`, `StoreHandle(ref)` and `AddStoreListener`.
- `storage_current.go`: on Community an island-holding device's handle is its own service's `Transport(peer)` with no
  token minted or sent; it tracks Current (where the network's content belongs, from `StorageMode`) apart from InUse
  (the store this device's clients use until a move completes, D-EVS-80).
- `storage_log_client.go`: GET and POST `/network/config/projection`, POST `/network/config/delta` and POST
  `/network/config/reseed` over a handle's transport with no credential (I-7: the api jwt and DPoP proof never reach
  another device); the follower, bootstrap, pending statements, bridge filing, the config writer and the site-loss
  upload take the log through `handle.Log()`; the follower's anchor and `authlog/` are per store, rebuilt on a Genesis
  change.
- `evs_http.go` and `gkm_api.go` send no Authorization and re-mint nothing on 401 when the endpoint is
  peer-authenticated, and swap endpoints atomically; hints come from the service in process (`evs_component.go`). On
  "pro" and "team" every client is byte-for-byte as today.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run
  'StoreHandle|StorageCurrent|StorageLogClient' && (cd cli && lowgo test -count=1 . -run DaemonClients)`, then
  landcheck
- They prove: FS-128's island cases: no exchange call for an evs or gkm audience on Community, the log sequenced by
  the device's own service; a Pro twin unchanged; a 32 MiB read and an 8 MiB segment PUT through the in-process
  transport (its working-set probe is storage-memory-probes', after the Blobs commit)
- Rows: FS-128.

### T14 `storage-island-genesis`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-current-store.

**Builds.** Islands (D-EVS-73, D-TEAM-34): on Community with no network store each device's first use makes its
island's own Genesis, naming the device as its owner's first, and its own service sequences that log; D-CORE-25's
offer to bind the member's existing recovery code.

DESIGN: §7.9's island and TOFU rows, Bootstrap's local row, D-EVS-73, D-TEAM-34, D-CORE-25, §10.8, FS-128.

**Files** (8).
- Change:
  `sidecar/sidecar_config_bootstrap.go`, `sidecar/cli/cmd_keychain_recovery.go`, `sidecar/cli/cmd_keychain.go`,
  `sidecar/cli/cmd_login.go`
- Create:
  `sidecar/storage_island.go`, `sidecar/storage_island_test.go`, `sidecar/sidecartest/fault/fs128.go`,
  `sidecar/sidecartest/fault/fs128_test.go`

**What the code must do.**
- First-use island bootstrap when the tier is free, no network store is listed and the invite's bundle names no store:
  the Genesis and base 1 go to this device's own service through `handle.Log()`, never api; a device enrolled later
  starts an island of its own; a repo named notes on two islands is two repos.
- D-CORE-25: an island's first device, finding its member with no recovery binding in that island's log, offers `ur
  keychain recovery-bind`, which reads the existing 12 words from /dev/tty and signs the island's RecoveryBind and
  `genesis_sig` through `keychain.recovery_bind`; `ur login` offers it before drawing a new code.
- The store suite and the admission rows run with the island's service as sequencer (D-TEST-19).

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'Island|RecoveryBind|Fs128' && (cd cli && lowgo test -count=1 -tags sidecar_testhooks . -run 'RecoveryBind|Login')`,
  then landcheck
- They prove: FS-128's desktop case on T2 (each island its own Genesis, config, log, groups and generations; a call
  naming another island's repo refused as unknown; the tier rule refusing what api refuses; api holding no log entry,
  proj/ object or token; the Pro twin sharing one store); S1's Community clause; the recovery-bind prompt
- Rows: FS-128.

### T15 `storage-community-gates`

**Repos.** sidecar. **Milestone.** M2 (FS-139's flows case at M4, sockets at M5).

**After.** storage-log-sequencer, cacl-m14-01. Cacl-m14-01 holds acl_eval.go.

**Builds.** Gates' Community rule (D-ACL-26): every server point treats a Community network as one without a config
repo, checking only that both ends are its clients, while halts, quotas and removals still stand.

DESIGN: §8.9, §8.10, D-ACL-26, D-ACL-27, FS-139, FI-34.

**Files** (10).
- Change:
  `sidecar/acl_gate.go`, `sidecar/acl_gate_source.go`, `sidecar/acl_gate_api_source.go`, `sidecar/acl_gate_view.go`,
  `sidecar/acl_eval.go`, `sidecar/sidecartest/fake_api_config.go`, `sidecar/sidecartest/fake_api_exchange.go`,
  `sidecar/sidecartest/fake_api_core.go`
- Create:
  `sidecar/sidecartest/fault/fs139.go`, `sidecar/sidecartest/fault/fs139_test.go`

**What the code must do.**
- A gate status `AclGateLocalStore`, re-polled and replaced by a loaded state at an adoption; `ErrAclGateLocalStore`;
  `AclGateDirectSource.LocalStore`, nil for evs and gkm; `acl_gate_api_source.go` maps api's positive `local_store`
  marker; `AclReasonLocalStore`. A gate learns "local" from api's definitive marker and the tier fact both, so a
  misanswer leaves Pro and Team unchanged.
- `AclGateView` answers the Community view on every method: contracts between two clients pass as Network data, every
  check that is not policy stands.
- D-ACL-27's audit: an unadmitted peer bound to a sidecar is never classed `AclSubjectClient`
  (`bridge_compile_rows.go` and the accept hooks); a change there is raised to the bridge's lane.
- FakeApi gains per-network `SetLocalStore`: 409 `local_store`, the exchange's Community rule, no `no_genesis`,
  remove-client's signed path. The sockets service's view is storage-sockets-gate's.

**Tests.**
- Commands: `cd sidecar && lowgo test -tags sidecar_testhooks -count=1 . ./sidecartest/... -run
  'LocalStore|Community|Fs139'`, then landcheck
- They prove: FS-139 at T2: a flow the store's policy denies passes every gate on membership alone and is refused by
  Y's AclEngine; a revocation removes R's client at api at once; the Pro twin refused at the gates
- Rows: FS-139.

### T16 `storage-revoke-at-api`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-island-genesis, storage-community-gates.

**Builds.** A revoking device also removes the client at api in the same act (§7.10's Community paragraph), so
connect, sockets and the edges refuse it at once while the islands apply the revocation at their next config apply.

DESIGN: §7.10, owner decision 816's answer 15, D-TEAM-38, FS-139's revocation clause, FS-146's mechanism.

**Files** (6).
- Change:
  `sidecar/identity_act.go`, `sidecar/identity_pending.go`, `sidecar/api_routes_core.go`,
  `sidecar/config_member_remove.go`
- Create:
  `sidecar/identity_remove_api.go`, `sidecar/identity_remove_api_test.go`

**What the code must do.**
- Every SidecarRevoke but `unpaired`, and each MemberRevoke subject, keeps a `pending-remove/<id>` record in the same
  act, posted to `remove-client {signed}` at once whatever the holder's state and retried until api answers, ahead of
  the write queue; Pro and Team keep today's path.

**Tests.**
- Commands: `cd sidecar && lowgo test -tags sidecar_testhooks -count=1 . -run 'RemoveAtApi|PendingRemove'`, then
  landcheck
- They prove: `TestRemoveAtApi*`, `TestPendingRemove*`: the removal lands with the holder away and across a kill;
  `unpaired` never posts
- Rows: FS-139, FS-146.

### T17 `storage-bridge-derive`

**Repos.** sidecar. **Milestone.** M2 (§23.4 has §17 on Community at M4, from M2's islands).

**After.** storage-island-genesis, storage-current-store.

**Builds.** Community's overlay addresses derived from each device's id (D-BRIDGE-29, decided) behind one address
policy, so the owner's answer to D-BRIDGE-30 (no block choice on Community, owner-open) changes one constructor.

DESIGN: §17.4's Community addresses, §17.8's On Community, D-BRIDGE-28, D-BRIDGE-29, D-BRIDGE-30 (owner-open),
D-BRIDGE-16, FS-148's address clause.

**Files** (10).
- Change:
  `sidecar/bridge_address.go`, `sidecar/bridge_file.go`, `sidecar/config_bootstrap.go`,
  `sidecar/bridge_statement_rules.go`, `sidecar/bridge_ledger.go`
- Create:
  `sidecar/bridge_address_derive.go`, `sidecar/bridge_address_policy.go`, `sidecar/bridge_address_derive_test.go`,
  `sidecar/bridge_file_community_test.go`, `sidecar/bridge_ledger_community_test.go`

**What the code must do.**
- `bridge_address_derive.go`, untagged so the VPN component's compile can check a paired peer's address:
  `CommunityBridgeAddress(networkId, sidecarId, i)` (k from SHA-256 over the address label, the network id, the
  sidecar id and i, mod 32,258, in the lower /17 outside `<block>.0.0/24`) and `CommunityBridgeDerivationOf`
  recovering i (§17.4's claim names it; BridgeAddressBody carries only the address);
  `CommunityBridgeBlock(networkId)`, D-BRIDGE-30's j-th of 62 /16s, is the proposed block source.
- `bridgeAddressPolicy`, one interface for block, claim, check, may-choose-address and may-choose-block: a hosted
  implementation (today's random, chosen, cycled) and a community one (derived). Until the owner answers D-BRIDGE-30,
  the community policy derives the addresses within whatever block the store records and derives the block only where
  the store records none (an island's first head), so neither answer is built in: the narrowing "no block chosen on
  Community" (refusing `ur bridge block` there) is the one constructor the answer switches on.
- The ledger's check that a claim is a derivation applies to cross-island inputs (reach answers, an asker's view)
  only; within a store first-claim-wins stays, since readers carry no signed Community marker (a gap under
  D-BRIDGE-30, listed for the owner in section 9). `ur tun ip <ip>` takes the derived address on Community.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run
  'TestBridgeCommunity|TestBridgeAddressDerive'`, then landcheck
- They prove: Vectors for i = 0 to 7 and for the proposed block; a taken derivation moves to the next i; on Pro
  behavior unchanged (the twin); `ur bridge block` refused on Community only behind the policy switch
- Rows: FS-148.

**Simplification of 2026-12-02** (COMPUTE-PLAN.md's section; the queue carries the same): D-BRIDGE-30 adopted (QD-1681): the narrowing is on: Community's block is derived, `ur bridge block` is refused on Community, and the ledger's derivation rule applies within a store too, on a signed Community marker carried where the island's first head is signed (T14's Genesis); a question if no signed record can carry it without an unfixed format.

### T18 `storage-migrate-routes`

**Repos.** sidecar connect. **Milestone.** M2.

**After.** storage-wire, storage-engine-local, cacl-m14-01, outbound-answer-links, tls-signin-charge-api. The last two
hold connect/api/bringyour.yml; storage-engine-local changes evsservice/engine.go, quota_gate.go and settings.go
first.

**Builds.** Evs's and gkm's migration routes (§11.12's Migration): a repo placed arriving under a migration, its
history copied in re-seed mode with the quota gate kept, its object list, the cut-over and the frees, and the
store-wide object routes an export reads.

DESIGN: §11.12's Migration, list and same-id rows, §11.13's re-seed mode, §11.13.1's copy and verify rows, D-EVS-77,
D-KEYS-29, FS-132, FS-133's same-id rule.

**Files** (24).
- Change:
  `sidecar/evsservice/repo_state.go`, `sidecar/evsservice/repo.go`, `sidecar/evsservice/place.go`,
  `sidecar/evsservice/push.go`, `sidecar/evsservice/engine.go`, `sidecar/evsservice/reseed.go`,
  `sidecar/evsservice/quota_gate.go`, `sidecar/evsservice/shred.go`, `sidecar/evsservice/refusal_codes.go`,
  `sidecar/evsservice/settings.go`, `sidecar/gkmservice/routes.go`, `sidecar/gkmservice/service.go`,
  `sidecar/evs_repo_state.go`, `connect/api/bringyour.yml`
- Create:
  `sidecar/evsservice/migrate.go`, `sidecar/evsservice/migrate_test.go`, `sidecar/evsservice/objects_list.go`,
  `sidecar/evsservice/objects_list_test.go`, `sidecar/evsservice/move.go`, `sidecar/evsservice/move_test.go`,
  `sidecar/evsservice/store_objects.go`, `sidecar/evsservice/store_objects_test.go`, `sidecar/gkmservice/migrate.go`,
  `sidecar/gkmservice/migrate_test.go`

**What the code must do.**
- `POST /evs/v1/repos/<id>/migrate` (`EvsMigrateRequest`): re-seed mode for a repo placed arriving under the migration
  (`PUT ?migration=`; in a merge only once its RepoCreate is projected), the quota gate kept; `GET
  /evs/v1/repos/<id>/objects?after=` (1,000 a page, logical keys hashed as served; question
  storage-plan-migration-object-list); `POST .../move {migration_id, to: moving|moved|active}`; a guard answering a
  moved repo 409 MOVED naming the mode and refusing an arriving repo every route but the migration's; a push to a
  moving repo 409 MOVING at 5c; the moved tombstone freed by phases 1 to 6, a hold stopping it; `GET
  /evs/v1/store/objects` and `GET /evs/v1/store/object/<key>` for an Owner's consented device on a local store.
- gkm: a migration repo-state admitting arriving for forms, the ladder and recovery wraps (today's recovery-wrap route
  takes active only), and `POST /gkm/repos/<id>/migrate`, one object a call, create-once, while arriving (question
  storage-plan-gkm-migrate-route); `connect/api/bringyour.yml` documents every route.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks ./evsservice/ ./gkmservice/ -run
  'Migrat|Objects|Move'`, then landcheck; after main-merge-server, `ROOT/.stack/server-test.sh <server dir> -count=1
  ./evshost -run '^TestEngineRoutesAreBringyourYmlsEvsOperations$'`
- They prove: A stale client's push to a moved source refused; a destination refusing a repo it does not hold;
  arriving refuses all but the migration; the list pages; the same-id rule (FS-132's and FS-133's server halves)
- Rows: FS-132, FS-133.

**Shared lists.** connect/api/bringyour.yml.

### T19 `storage-migrate-engine`

**Repos.** sidecar. **Milestone.** M2 (network-store directions in storage-moves at M5).

**After.** storage-current-store, storage-migrate-routes, storage-island-genesis, storage-log-sequencer. And the
owner's Blobs commit, whose streaming segment PUTs the copy needs.

**Builds.** The migration engine (D-EVS-77) between an island and the hosted store, each way: inventory, copy in
version order, verify against the source's list, cut-over and free, whole moves carrying the log first, resumable
after a kill at any step, and the bar's pending state.

DESIGN: §11.13.1's moves, driver, inventory, copy, verify, resume and bar rows, §11.12's Migration, D-EVS-77,
D-EVS-80, R-EVS-30, D-TEAM-36, D-TEST-20, FS-132, FS-135, FS-136, FI-33.

**Files** (22).
- Change:
  `sidecar/evs_reseed.go`, `sidecar/evs_mirror.go`, `sidecar/settings_storage.go`,
  `sidecar/sidecartest/fault/gate_m2_out.go`
- Create:
  `sidecar/storage_migrate.go`, `sidecar/storage_migrate_record.go`, `sidecar/storage_migrate_inventory.go`,
  `sidecar/storage_migrate_copy.go`, `sidecar/storage_migrate_verify.go`, `sidecar/storage_migrate_whole.go`,
  `sidecar/storage_migrate_pending.go`, `sidecar/storage_migrate_test.go`, `sidecar/storage_migrate_resume_test.go`,
  `sidecar/storage_migrate_probe_test.go`, `sidecar/sidecartest/storage_world.go`,
  `sidecar/sidecartest/storage_world_test.go`, `sidecar/sidecartest/fault/fs132.go`,
  `sidecar/sidecartest/fault/fs132_test.go`, `sidecar/sidecartest/fault/fs135.go`,
  `sidecar/sidecartest/fault/fs135_test.go`, `sidecar/sidecartest/fault/fs136_device_test.go`,
  `sidecar/sidecartest/fault/fi33.go`

**What the code must do.**
- `Sidecar.StorageMigrations() *StorageMigrationEngine` with `List`, `Start(ctx, migrationId, destinationId, origin)`,
  `Resolve`, `Pause`, `Resume`, `Review`, `ApproveReview` and `Pending()`; types mirroring §18's `SidecarMigration`,
  `SidecarMigrationRepo` and `SidecarMigrationClash`; reasons designated, upgrade, downgrade, lapse, store_moved,
  store_removed, holder_stopped, holder_lost and import; states pending, clash, running, paused, done and failed; only
  `SidecarActConfirmed` starts, resolves, pauses or resumes (MCP gets `ErrStorageRefused`).
- Inventory: sizes from the list route, the destination's room (the hosted limit less the network's stored bytes from
  QuotaLimits, question storage-plan-wizard-hosted-room, or a held store's cap and disk), a per-repo admin check
  naming a device that can, a vault's history apart, the time estimate. Copy per repo: ERASEs first, history in
  version order through `/migrate` or segment PUTs streamed from Blobs, slots last, rounds while the source moves, the
  cut-over to moving and a final round, so a write taken mid-run moves before the free. Verify: the destination's
  objects against the source's list by SHA-256, activate, the source moved and freed; a mismatch stops that repo
  naming the object, the source untouched; nothing skipped is freed.
- Whole moves (`storage_migrate_whole.go`): the log handed over first (the source's holder sequencing until the
  destination holds every entry, then stopping at its tip through the log core's `Moved` hook), then the config, then
  each repo in §19.10's order, gkm objects byte for byte; the upgrade's first move ending in api's adopt (FakeApi
  until storage-log-adopt-server); a downgrade's move down with the mail repos first and the destination's holder
  pulling; the renewal twin, Current going back to hosted and the moved-down repos showing the bar (D-TEST-20).
- Resume: the `migrate/` record in the mover's store (or its sealed state where the source is hosted or an export)
  plus the driver's sealed record, every destination write create-once with equal bytes done; barriers at the
  inventory, each copy, verification and free. At M2 the driver is the mover (this device's island and the hosted
  store). `Net.SetTier` in sidecartest runs §20's upgrade or downgrade; FI-33's oracle is bound here.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/... -run
  'StorageMigrate|Fs132|Fs135|Fs136Device|Fi33'`, the probe alone in its process, then landcheck
- They prove: FS-132's M2 directions (an upgrade's islands into hosted, hosted into a chosen device's island in a
  downgrade's grace) with every repo kind, a 20 MiB file and a git-mode ref, killed and PowerLossed after the
  inventory, each copy, each verification, between a repo's last verification and its free, and mid-free; pause and
  resume; FS-135's device side; FS-136's device side with the renewal twin; FS-141's pending state; the copy's
  working-set probe
- Rows: FS-132, FS-135, FS-136, FS-141, FI-33.
- Ledger task: EVS1-M2-52 (question storage-plan-task-ids).

**Shared lists.** sidecar/settings_storage.go, sidecar/sidecartest/fault/gate_m2_out.go (registration lines; keep both
sides' at track-sync).

### T20 `storage-migrate-keys`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-migrate-engine, cacl-m14-01. Cacl-m14-01 holds gkm_reform.go and gkm_members.go.

**Builds.** Keys, admissions and the history boundary across a migration (D-KEYS-29, D-EVS-82): repos keep their ids
and keys, readers under the destination's config get RK_g by LATE deliveries, a merge's first writer rotates, sidecars
admitted only in the source are listed for re-admission, and EvsMoved marks the moved history.

DESIGN: §11.13.1's keys, readmit and boundary rows, §10.5's merge row, D-KEYS-29, D-EVS-82, RECORD.md's D-RECORD-16
boundary, FS-134, FS-133's boundary, FI-28.

**Files** (15).
- Change:
  `sidecar/gkm_reform.go`, `sidecar/gkm_access.go`, `sidecar/gkm_rotate.go`, `sidecar/gkm_deliver.go`,
  `sidecar/evs_verify.go`, `sidecar/evs_read.go`, `sidecar/evs_history.go`
- Create:
  `sidecar/storage_migrate_keys.go`, `sidecar/storage_migrate_boundary.go`, `sidecar/storage_migrate_readmit.go`,
  `sidecar/evs_moved_statement.go`, `sidecar/storage_migrate_keys_test.go`, `sidecar/evs_moved_statement_test.go`,
  `sidecar/sidecartest/fault/fs134.go`, `sidecar/sidecartest/fault/fs134_test.go`

**What the code must do.**
- A GroupForm at the destination's pin naming the old group and generation, the old GenRotates by the ladder route,
  LATE RK_g deliveries to the destination's holders each judged at its own state, RecoveryWraps to each reading
  member's current binding, resumable; after a merge the first writer rotates at the destination's pin before writing,
  cause REMOVE where a source holder is no destination holder, else REQUEST; wraps to recipients the destination does
  not admit stay behind.
- The driver signs `EvsMoved` per ref at the cut-over (SIGNED_EVS_MOVED, purpose evs-moved) and the destination keeps
  it at `reseed/<repo>/<ref>`; readers take the history at or below it judging no pin, checking the chain and the
  rules no right excuses, a signer the destination does not admit vouched for by EvsMoved (question
  storage-plan-merge-unverified-statements); `ur evs log` marks the boundary.
- Readmit: sidecars admitted only in the source (agents, tagged servers it sponsors), never a paired member device,
  listed at the wizard's end; grants the source's access log held for subjects the destination admits filed again
  there.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'StorageMigrateKeys|EvsMoved|Fs134'`, then landcheck
- They prove: FS-134 (deliveries per state, a revoked sidecar getting none, islands' groups their own, re-admission, a
  kill between a free and its deliveries delivering each once) and FS-133's boundary clauses
- Rows: FS-134, FS-133, FI-28.

### T21 `storage-migrate-clash`

**Repos.** sidecar. **Milestone.** M2 (mail merges at M7, the listeners repo at M13a).

**After.** storage-migrate-keys.

**Builds.** Clashes, asked one at a time (D-EVS-78): keep both, merge or skip per kind, singletons offering merge or
skip, the config's merge reviewed by a config writer, and a repo the destination already holds by id moving only its
newer versions.

DESIGN: §11.12's clash and merge rows, D-EVS-78, D-UI-5, D-UI-6, D-TEST-20, FS-133.

**Files** (14).
- Change:
  `sidecar/storage_migrate.go`, `sidecar/storage_migrate_copy.go`
- Create:
  `sidecar/storage_migrate_clash.go`, `sidecar/storage_migrate_merge.go`, `sidecar/storage_migrate_merge_files.go`,
  `sidecar/storage_migrate_merge_git.go`, `sidecar/storage_migrate_merge_config.go`,
  `sidecar/storage_migrate_replay.go`, `sidecar/storage_migrate_clash_test.go`,
  `sidecar/storage_migrate_merge_files_test.go`, `sidecar/storage_migrate_merge_git_test.go`,
  `sidecar/storage_migrate_merge_config_test.go`, `sidecar/sidecartest/fault/fs133.go`,
  `sidecar/sidecartest/fault/fs133_test.go`

**What the code must do.**
- Detection in D-UI-5's order; per-kind choices; keep both naming "(<device>)", "(hosted)" or "(export <date>)"; the
  choice persisted before its effect, so a kill between them keeps it.
- `RegisterStorageMerge(kind, StorageMergeFunc)`: a registry by RepoKind, a kind with no registered merge offering
  only skip and keep both, never a false merge; files (file by file, both versions kept where both changed), git
  (desktop legs, through `evs_local_import.go`, a same-named branch with other history suffixed `-<device>`), the
  config (ST9's review, signing into the destination only what a config writer approves), mailcfg (the union, the
  destination's record kept where both hold one), agents (the union in time order, D-SKILL-13's suffix). Mail, the
  vault and listeners register from their own tracks.
- D-TEST-20's same-id case: where the source's history extends the destination's head only later versions move; a
  source that is a prefix of the destination moves nothing; a diverged repo offers merge (replayed as writes under
  version checks, `storage_migrate_replay.go`) or skip.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'StorageMigrate(Clash|Merge)|Fs133'`, then landcheck
- They prove: FS-133's M2 kinds through `--resolve` and `Migrations().Resolve`, keep both absent for singletons, a
  kill between a choice and its effect keeping it, the same-id cases
- Rows: FS-133.

### T22 `storage-export-import`

**Repos.** sidecar. **Milestone.** M2 (the network store's export at M5).

**After.** storage-wire, storage-migrate-routes, storage-migrate-engine, storage-harness. And the owner's Blobs
commit.

**Builds.** `ur storage export` and `import` (D-EVS-79): a store's sealed objects as they are and a signed manifest,
one consistent snapshot, resumable, checked whole before any import write, and offered as a migration source.

DESIGN: §11.13.1's export and import paragraph, D-EVS-79, §11.12's export and residual rows, D-PHASE-7, FS-138, CC5.

**Files** (15).
- Change:
  `sidecar/evs_erase_completion.go`, `sidecar/storage_service.go`, `sidecar/storage_backend.go`
- Create:
  `sidecar/storage_export.go`, `sidecar/storage_export_manifest.go`, `sidecar/storage_import.go`,
  `sidecar/storage_folder.go`, `sidecar/storage_import_residual.go`, `sidecar/storage_export_test.go`,
  `sidecar/storage_import_test.go`, `sidecar/storage_export_manifest_test.go`,
  `sidecar/testdata/storage_manifest_v1/vectors.json`, `sidecar/storage_export_probe_test.go`,
  `sidecar/sidecartest/fault/fs138.go`, `sidecar/sidecartest/fault/fs138_test.go`

**What the code must do.**
- `Sidecar.StorageExport(ctx, folder, progress)`: objects as they are under
  `<dir>/ur-store-<network_id>-<export_id>/`, then the manifest; one consistent snapshot through a service lease that
  holds GC, purge, drop and shred deletions with a frozen listing (`StorageService.ExportSnapshot`), every ref's head
  read at the start; resumable, writing only what it lacks; a device whose store another holds reads through the store
  routes (in process at M2, `evs/store` at M5).
- `EvsStoreManifest` format 1 (question storage-plan-manifest-shape), signed purpose `store-export`, built and
  verified as a stream; frozen vectors in testdata/storage_manifest_v1/.
- `Sidecar.StorageImport(ctx, folder, origin)`: the signature (the signer's key from the export's own log), every
  object's SHA-256 and the network id checked before any write; the export opened read-only (`OpenReadOnly`, no lock
  file, nothing written) as a migration source, a whole move into a new holder or a merge; afterwards each device
  re-applies each ERASE its ledger holds that the export predates.
- `StorageFolder{CreateFile, OpenFile, ListFiles}` and `NewStorageDirFolder(path)`, which the sdk adapts.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'StorageExport|StorageImport|Fs138'`, the probe alone, then landcheck
- They prove: FS-138 (CC5's scan finds no canary or key; a killed export rerun with no stale object; a changed byte, a
  missing object, a manifest naming an object it lacks and another network's export each refused before any write; a
  new device restoring every repo with its id and keys; the lost-holder twin); the export's working-set probe
- Rows: FS-138.

### T23 `storage-daemon-migrate`

**Repos.** sidecar. **Milestone.** M2.

**After.** storage-daemon-core, storage-migrate-clash, storage-export-import.

**Builds.** The person's migration, export and import acts at the daemon and CLI (D-CORE-22, D-CORE-23): the wizard's
steps on the terminal, and uninstall-daemon on a store indexer.

DESIGN: §5.8's storage.* methods, D-CORE-22, D-CORE-23, §11.13.1's driver row, FS-132's, FS-133's and FS-138's CLI
legs, FS-141.

**Files** (8).
- Change:
  `sidecar/daemon_idle.go`, `sidecar/cli/cmd_install_daemon.go`, `sidecar/cli/cmd_storage.go`
- Create:
  `sidecar/daemon_storage_migrate.go`, `sidecar/cli/cmd_storage_migrate.go`, `sidecar/daemon_storage_migrate_test.go`,
  `sidecar/cli/cmd_storage_migrate_test.go`, `sidecar/cli/cmd_install_daemon_storage_test.go`

**What the code must do.**
- Methods: `storage.migrations` and `storage.export {dir}` plain; `storage.import {dir}`, `storage.migrate {migration,
  destination, clash, choice}`, `storage.pause` and `storage.resume` Confirm; export and migrate start jobs and answer
  at once, progress as `storage` events, a repeat call resuming.
- CLI: `ur storage export <dir>` and `import <dir>`; `ur storage migrate [--resolve <clash> keep-both|merge|skip]`,
  which with no option walks the wizard's steps on /dev/tty (what moves, each clash with only its choices, moving with
  progress, done with the readmit list).
- `IndexerDesignations` carries `Store`, and `RetireIndexer` refuses a store designation (`ErrStorageStoreHeld`);
  `uninstall-daemon` on a store indexer refuses until the store's move completes, and `--purge` on a device holding a
  store names its size, offers `ur storage export` and deletes only after the person confirms the loss on /dev/tty.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run TestDaemonStorageMigrate && (cd cli &&
  lowgo test -count=1 -tags sidecar_testhooks . -run 'TestUrStorageMigrate|TestUrUninstallDaemon')`, then landcheck
- They prove: The Confirm flags; clash answers; export answering at once and resuming; uninstall-daemon refused with a
  store designation standing; a declined `--purge` deleting nothing
- Rows: FS-132, FS-133, FS-138, FS-141.

### T24 `storage-memory-probes`

**Repos.** sidecar. **Milestone.** M2 (§5.1 item 8).

**After.** storage-service, storage-current-store, storage-harness. And the owner's Blobs commit (owner decisions 814
and 815), whose streaming segment PUTs and reads these probes need.

**Builds.** The working-set proofs for the local backend and an island's own reads and writes through its service.

DESIGN: §11.15's working set, §22.5's heap probe, owner decisions 814 and 815, STORAGE-HANDOFF §5.1 item 8.

**Files** (3).
- Create:
  `sidecar/storage_backend_workingset_ext_test.go`, `sidecar/storage_stream_workingset_ext_test.go`,
  `sidecar/sidecartest/fault/gate_m2_storage_memory.go`

**What the code must do.**
- The backend's PutStream, Get and GetRange, and an island's segment upload and read through `DialStream`, each
  streaming 64 MiB and more under `heapprobe`, hold under 4 MiB, each shown to fail on a buffering variant; a gate
  lists the migration's copy and verify, export and import as §5.1 item 8's paths, failing closed until each one's own
  track registers its probe.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run WorkingSet`, each probe alone in its
  process, then landcheck
- They prove: The four probes and the gate listing

### T25 `storage-record-v3-read`

**Repos.** sidecar. **Milestone.** M3 (record.proto's freeze carries version 3).

**After.** safe-m13-10, design-merge-814. And the owner's Blobs commit; safe-m13-10 holds record_disclose.go.

**Builds.** The known follow-up: readers still open record bodies whole; version-3 agent signatures sign
SHA-256(body), so a body past the working set streams through its open and its hash and is checked without being held.

DESIGN: RECORD.md's D-RECORD-17, D-MCP-40, owner decision 815's follow-up 17, §22.9's memory row.

**Files** (12).
- Change:
  `sidecar/record_reader.go`, `sidecar/record_copy.go`, `sidecar/record_agent_body.go`,
  `sidecar/record_verify_packet.go`, `sidecar/record_body.go`, `sidecar/session_reader.go`,
  `sidecar/record_export.go`, `sidecar/record_disclose.go`, `sidecar/cli/cmd_record_disclose.go`
- Create:
  `sidecar/record_open_stream.go`, `sidecar/record_open_stream_test.go`, `sidecar/record_reader_workingset_test.go`

**What the code must do.**
- `record_open_stream.go`: the one-shot XChaCha20-Poly1305 open streamed into a Blob, Poly1305 over the ciphertext and
  SHA-256 for the commitment, plaintext released only after the tag; the AgentSignedBody framing parsed in a stream,
  the body section hashed and version 3's `record-agent-hash` verified (question storage-plan-record-stream-check,
  which also reads D-MCP-40's "each frame's tag" against RECORD.md's one-shot seal).
- Readers 1 to 6 (`RecordReader.openBody`, `fetchBodiesWithLock`, `RecordOpened.KindBody` and `VerifyRecordOpening`,
  `recordVerifyOpeningBody`, record_disclose's openings, `RecordAgentBodyOpen`) take it; bodies above
  `SidecarRecordSettings.ReadBodyByteCount` (1 MiB) stay in `RecordReadEntry.BodyBlob`; a version-2 body is read whole
  within the blob cap, a named exception since no v2 entry is deployed.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run
  'TestRecord(ReaderVerifiesALarge|OpenStream|OpeningStreams|PacketVerifies)'`, each working-set test alone, then
  landcheck
- They prove: `TestRecordReaderVerifiesALargeAgentBodyAsItStreams` (heapprobe, a 24 MiB v3 entry and a 6 MiB session
  body, failing on today's `openBody`), `TestRecordOpenStreamIsRecordOpen`, `TestRecordOpeningStreamsAV3Body`,
  `TestRecordPacketVerifiesAV3BodyStreaming`, the v2 and v3 cross-refusals

### T26 `storage-tiers-server`

**Repos.** operator-core server sidecar config connect. **Milestone.** M2.

**After.** main-merge-server, design-merge-814, storage-daemon-core, team-create-in-place, tls-signin-issuer,
tls-signin-charge-api, outbound-answer-links. The last four hold server/db_migrations_sidecar_pending.go or
connect/api/bringyour.yml.

**Builds.** Community's hosted storage at 0 and the grace's state at api: §20.7's grace kind and end on
network_quota_state, the over-limit list's grace map (read whatever enforce_sidecar_limits says), QuotaLimits' grace
fields for devices, and the paid limit a lapse's mail may fill.

DESIGN: §20.4, §20.5, §20.7's downgrade row and grace, §20.14, D-QUOTA-13, D-QUOTA-14, D-QUOTA-17, D-QUOTA-19,
D-EVS-80, §19.7 (MG2's §20 part), §2.8 api-13, owner decision 816's answers 7, 13, 14, 18 and 22.

**Files** (20).
- Change:
  `operator-core/quota.go`, `sidecar/host_quota.go`, `sidecar/api_quota_http.go`, `sidecar/api_quota_twin_test.go`,
  `sidecar/api_limits.go`, `sidecar/api_limits_test.go`, `sidecar/sidecartest/fake_quota.go`,
  `server/model/network_quota_state_model.go`, `server/model/quota_capacity_model.go`,
  `server/quotahost/quota_api.go`, `server/quotahost/quota.go`, `server/db_migrations_sidecar_pending.go`,
  `server/db_migrations_sidecar_pending_test.go`, `server/local/sidecar-columns.yml`, `config/all/pro.yml`,
  `connect/api/bringyour.yml`
- Create:
  `server/model/network_downgrade_grace_model.go`, `server/model/network_downgrade_grace_model_test.go`,
  `sidecar/storage_grace_status.go`, `sidecar/storage_grace_status_test.go`

**What the code must do.**
- `operator-core/quota.go`: `QuotaLimits.GraceKind` (`json:"grace_kind,omitempty"`, `lapse` or `chosen`) and
  `GraceEndTime *time.Time` (`grace_end_time`), the constants `QuotaGraceKindLapse` and `QuotaGraceKindChosen`,
  `QuotaGrace{Kind, EndTime, Refusal, MailRefusal *QuotaRefusal}` and `QuotaOverLimit.GraceNetworks
  map[connect.Id]*QuotaGrace`. The sidecar aliases them (`host_quota.go`), the page Worker leg's twin
  (`api_quota_http.go`) carries them, `SidecarApi.Limits` refuses a kind outside "", lapse and chosen and an end
  without a kind, and `FakeQuota` gains `SetGrace`.
- `networkStorageLimitByteCount` answers no limit for the free tier, so `storage_over` is never set for a Community
  network by the deltas, the nightly reconcile or the downgrade job (D-QUOTA-13), and `config/all/pro.yml`'s
  `free.sidecar.storage` becomes 0 with §20.4's comment.
- Migration, appended to MG2's §20 part: `network_quota_state.grace_kind varchar(8) NULL`, `grace_end_time timestamp
  NULL` and a partial index on `(grace_end_time, network_id) WHERE grace_end_time IS NOT NULL`, additive and nullable;
  `server/local/sidecar-columns.yml` maps both to api-13.
- `GetQuotaOverLimit` adds the grace map from rows with a grace end, whatever `enforced` says, keeping a row only
  while `NetworkTierOf` reads free (paying lifts it within the tier cache): `Refusal` is `{storage, 0, count, upgrade:
  true}`; `MailRefusal` is nil for a lapse (or a kind not yet known) under its paid limit, the paid limit's refusal
  past it, and `Refusal` for a chosen downgrade.
- `NetworkQuotaLimits` adds the grace fields from a snapshot with no Postgres read on a warm path (R-QUOTA-5), and
  adds the hosted `stored_byte_count` as §11.12's inventory row needs (question storage-plan-wizard-hosted-room).
- `network_downgrade_grace_model.go`: `NetworkDowngradeGrace{NetworkId, Kind, EndTime, DowngradeTime, FromTier,
  PaidStorageLimitByteCount}`, `GetNetworkDowngradeGrace`, the snapshot reader `NetworkDowngradeGraceOf`, the paid
  limit from `networkStorageLimitByteCount(fromTier, networkSidecarLimitsOfTier(...))` (the Team limit only where the
  overage is priced; see section 8), the writers the grace pass uses (`StartNetworkDowngradeGraceInTx` writes only
  while the end is null, `SetNetworkDowngradeGraceKindInTx` only while the kind is null,
  `MoveNetworkDowngradeGraceEndInTx` a compare-and-set on the old end, `ClearNetworkDowngradeGraceInTx`) and
  `NetworkDowngradeGraceSettings` (LapseGrace 90 d, ChosenGrace 30 d, SnapshotTtl).
- `sidecar/storage_grace_status.go`: a `RegisterStorageStatusSource` source filling `SidecarStorageState`'s
  `GraceKind`, `GraceEnd` and `GraceWarning` from storage-daemon-core's cached limits, and raising a `storage` event
  on an Owner's device once at each warning lead (30, 7 and 1 days before a lapse's end; 7 and 1 before a chosen
  downgrade's), keyed so a restart raises none again (FS-136's device notices).
- `quotahost`: `QuotaApiOverLimit.Grace` (`{network_id, kind, end_time, refusal, mail_refusal}`), validated and
  cloned; `connect/api/bringyour.yml` documents the grace fields and the over-limit grace list.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 -timeout 280s -tags sidecar_pending ./model -run
  'Grace|CommunityStorage'`, the same for `./quotahost` and for `. -run 'SchemaGuard|GroupsAreAdditive'`
- Commands: `cd operator-core && lowgo test ./...`
- Commands: `cd sidecar && lowgo test -count=1 . -run 'QuotaTwin|SidecarApiLimits' && lowgo test -count=1 -tags
  sidecar_http . -run QuotaTwin`, then landcheck
- They prove: `TestCommunityStorageNeverOverLimit` (a count above 0, switch on and off, deltas, reconcile, the
  downgrade job): FS-131's "neither api's stored-byte count nor evs's over-limit list ever names the network"
- They prove: `TestQuotaOverLimitGraceWhateverTheSwitch`, `TestQuotaOverLimitGraceLapseMailRoom` (Pro, and Team with
  the overage priced and unpriced), `TestQuotaOverLimitGraceLiftedByRenewal`, `TestNetworkQuotaLimitsGraceFields`,
  `TestQuotaApiOverLimitGraceRoundTrip`, operator-core's `TestQuotaLimitsGraceJson`, sidecar's
  `TestSidecarApiLimitsGrace` and the twin test, `TestSidecarSchemaGuard` and `TestSidecarGroupsAreAdditive`
- Rows: FS-131, FS-136.

**Shared lists.** server/db_migrations_sidecar_pending.go (MG2's order), connect/api/bringyour.yml.

### T27 `storage-grace-evs`

**Repos.** sidecar. **Milestone.** M2 (FS-136's mail case passes at M7-out).

**After.** storage-tiers-server, design-merge-814, storage-migrate-routes.

**Builds.** Evs's side of a downgrade's grace: the hosted store read-only whatever the switch says, a lapse's mail
deposits taken up to the paid limit, a chosen downgrade's refused.

DESIGN: §20.7's downgrade row, §11.13.1's downgrade row, D-QUOTA-17, D-QUOTA-19, D-MAIL-20, D-MAIL-21, D-EVS-80.

**Files** (9).
- Change:
  `sidecar/evsservice/quota_gate.go`, `sidecar/evsservice/quota_gate_test.go`, `sidecar/evsservice/check.go`,
  `sidecar/evsservice/check_refs.go`, `sidecar/evsservice/auth.go`, `sidecar/evsservice/auth_state_acl.go`,
  `sidecar/evsservice/upload_segment.go`, `sidecar/evsservice/upload_segment_test.go`,
  `sidecar/sidecartest/fault/gate_m2_out.go`

**What the code must do.**
- `QuotaGate` refuses in the order storage, grace, spent. In any grace it refuses payload-adding uploads and pushes as
  at the limit, whatever `enforced` says, and passes reads, deletes, erasures (their CLOSURE charged as at the limit),
  maintenance, re-seed uploads, the migration's reads and frees, and config and mailcfg pushes.
- `QuotaPush.MailDeposit` is true for a push to a DEPOSIT ref in a MAILBOX repo or a general repo whose projected
  inbox is GROUP or ADMIN (`EvsRepoFacts.Inbox`, from `AclEvsAuthState.Repo`); a vault or record deposit is never
  mail. A lapse (kind lapse, or a kind not yet known) takes such a push while the grace's `MailRefusal` is nil, and
  refuses it past the paid limit, the sender's retries then waiting; a chosen downgrade refuses it with `Refusal`.
  Ingest pushes, the outbox and sent copies are refused in either grace.
- `CheckUpload(networkId, reseed, mailRepo bool)`: a segment upload into a mail repo passes within the lapse's room
  (question storage-plan-grace-deposit-uploads); the non-deposit push that would name it is refused at the push.
- FS-136's evs legs are registered in `gate_m2_out.go`, which this track alone of the grace tracks edits.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 ./evsservice/ -run 'QuotaGateGrace|CheckStorageLimit' && lowgo test
  -count=1 -tags sidecar_testhooks ./evsservice/ -run QuotaGateGrace`, then landcheck
- They prove: `TestQuotaGateGraceRefusesPayloadWhateverTheSwitch`, `TestQuotaGateGraceLapseMailDepositWithinRoom`,
  `TestQuotaGateGraceLapseMailPastRoomWaits`, `TestQuotaGateGraceChosenRefusesMail`,
  `TestQuotaGateGraceClosureAsAtTheLimit`, `TestQuotaGateGraceReseedUploadPasses`,
  `TestCheckStorageLimitMailDepositOnlyIntoMailRepos` (FS-136's evs clauses, D-MAIL-20, D-MAIL-21)
- Rows: FS-136.

### T28 `storage-grace-pass`

**Repos.** server config. **Milestone.** M2 (its Team case at M6).

**After.** storage-tiers-server, main-merge-server, design-merge-814.

**Builds.** Taskworker's hourly DowngradeGracePass: the grace's start, its kind from the market (behind the seam
D-QUOTA-18 leaves open), the warnings, the end's one move, and queuing the deletion.

DESIGN: §19.4's downgrade grace, D-OPS-23, §20.7, §20.14, D-QUOTA-18 (owner-open: plan around it), owner decision
816's answers 7, 13 and 18.

**Files** (22).
- Change:
  `server/sidecar_config.go`, `server/sidecar_gates.go`, `server/controller/subscription_details_controller.go`,
  `server/controller/subscription_controller.go`, `server/model/subscription_details_model.go`,
  `server/controller/account_message_outbox_controller.go`, `server/controller/email_templates_test.go`,
  `server/taskworker/taskworker.go`, `server/taskworker/quota_task_registration_test.go`,
  `server/taskworker/quota_task_schedule_test.go`, `config/main/sidecar.yml`, `config/canary/sidecar.yml`,
  `config/local/sidecar.yml`
- Create:
  `server/controller/downgrade_grace_kind.go`, `server/controller/downgrade_grace_kind_test.go`,
  `server/model/network_downgrade_grace_pass.go`, `server/model/network_downgrade_grace_pass_test.go`,
  `server/controller/storage_grace_warning.go`, `server/controller/email_templates/storage_grace_warning.html`,
  `server/controller/email_templates/storage_grace_warning.txt`,
  `server/controller/email_templates/storage_grace_warning.subject.txt`,
  `server/taskworker/work/downgrade_grace_work.go`

**What the code must do.**
- A gate `downgrade_grace` in sidecar.yml (`SidecarDowngradeGraceMode`: observe, warn, on; anything else reads
  observe), `observe` in main, canary and local.
- `RunDowngradeGracePass(ctx, now, after, settings, deps)` with `DowngradeGraceDeps{ReadEndReason, Mode, QueueDelete}`
  so model imports no controller. It finds networks by SQL on balances (a head row and no in-window pro balance, never
  the tier cache) plus the rows already in a grace, and re-reads the tier (`loadNetworkTierInConn`) and the head row
  before each step; a network that paid again has both columns cleared.
- The grace starts with its end written once: NetworkDowngradeTime plus 90 days, the lapse's, with the kind unknown;
  the kind is read from the market within `KindReadMax` (1 day), set once, and a chosen downgrade's end moved to NDT +
  30 days in that same write; with no reason by then the kind stays a lapse (question storage-plan-grace-detection).
- The D-QUOTA-18 seam, left open: `controller.MarketEndReason` (customer_cancel, payment_failed, payment_disputed,
  billing_retry_exhausted, price_increase_declined, one_time_ended, product_unavailable, developer_cancel, unknown)
  read by `ReadNetworkFallEndReason` from Stripe's `cancel_at_period_end` and `cancellation_details.reason`, the App
  Store's `expirationIntent` and Play's `canceledStateContext`; the mapping to a kind is
  `DowngradeGraceSettings.ChosenEndReasons`. Until the owner answers D-QUOTA-18 the default set is empty, so every
  fall is a lapse, the longer grace that keeps mail and deletes nothing sooner; D-QUOTA-18's proposal is the one line
  {customer_cancel} that the answer would set.
- Warnings at 30, 7 and 1 days before a lapse's end and 7 and 1 before a chosen downgrade's, each to
  `securityNoticeBillingRecipientsInTx` (a personal network's owner's sign-in addresses; a lapsed Team's Owners, then
  Billing admins), keyed `storage_grace:<network>:<NDT ms>:<lead days>:<address>` so a rerun sends none again,
  carrying the hosted count and the deletion day, never a repo name; a `storage` notice to Owners' devices is the
  device side's (storage-daemon-core reads the grace fields). A first warning sent late moves the end to its send time
  plus its lead in the same transaction, once.
- At the end, once every lead was sent and the mode is on, queue storage-grace-delete's job; observe mode logs each
  send and deletion it would make but still writes the kind and end the read-only list needs.
- Metrics with no network label: `urnetwork_downgrade_grace_networks{state}`,
  `urnetwork_downgrade_grace_warnings_total{kind,lead,result}`, `urnetwork_downgrade_grace_overdue{reason}`;
  `ScheduleDowngradeGracePass` hourly through `task.RunOnce("quota_downgrade_grace_pass")`.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 -timeout 280s -tags sidecar_pending ./model -run
  DowngradeGrace`, and the same for `./controller -run 'DowngradeGraceKind|EmailTemplates'`, `./taskworker -run
  'DowngradeGrace|QuotaTask'` and `. -run SidecarConfig`
- They prove: `TestDowngradeGraceKindFromEachMarket` (Stripe both reasons, Apple intents 1 to 5, Play user, system and
  developer, one-time, unknown), `TestDowngradeGraceUnknownReadsAsLapse`,
  `TestDowngradeGraceWarningsOnceAcrossRestart`, `TestDowngradeGraceLateFirstWarningMovesEndOnce`,
  `TestDowngradeGraceNoDeletionBeforeWarnings`, `TestDowngradeGracePaymentClears`,
  `TestDowngradeGraceTierCacheMisreadIgnored`, `TestDowngradeGraceObserveWarnOn`, `TestEmailTemplatesRender` (FS-136's
  warnings and timing)
- Rows: FS-136.

**Shared lists.** server/taskworker/taskworker.go's schedule.

**Simplification of 2026-12-02** (COMPUTE-PLAN.md's section; the queue carries the same): D-QUOTA-18 adopted (QD-1680): `DowngradeGraceSettings.ChosenEndReasons` = {customer_cancel}: a fall is chosen only on the customer's own cancellation, else a lapse, read once and kept.

### T29 `storage-grace-delete`

**Repos.** server sidecar. **Milestone.** M2.

**After.** storage-grace-pass.

**Builds.** The hosted deletion at a grace's end: each network's repos shredded one network at a time per metadata
cluster, then its gkm objects, proj/, projrows/, head row and {acl_} keys, a hold stopping it.

DESIGN: §11.13.1's delete row, §19.4, D-OPS-23, §11.12's shred phases, §21.9 (owner decision 526), FI-31.

**Files** (11).
- Change:
  `server/sidecarrestore/orphan_logs.go`, `server/model/abuse_retention_model.go`,
  `server/model/network_acl_head_model.go`
- Create:
  `server/sidecarrestore/network_evs_delete.go`, `server/sidecarrestore/network_evs_delete_test.go`,
  `server/taskworker/downgrade_grace_jobs.go`, `server/taskworker/downgrade_grace_jobs_test.go`,
  `server/model/network_downgrade_grace_delete.go`, `server/model/network_downgrade_grace_delete_test.go`,
  `sidecar/gkmservice/sidecar_objects.go`, `sidecar/gkmservice/sidecar_objects_test.go`

**What the code must do.**
- Extract `MoveRepoToShreddingUnsigned`, `QueueRepoShred` and `DeleteFirstClusterPrefix` from `orphan_logs.go` into
  `network_evs_delete.go`; the orphan job keeps its behavior and tests.
- The evs job `quota.downgrade_grace_delete`, one chain per metadata cluster (once key
  `quota.downgrade_grace_delete.<cluster_id>`), takes the earliest-ending due network that still has an active or
  deleted repo there (ids from `CurrentWorkerConfigLogSequencer().RestoreRepoIds`, placement from place/), moves those
  repos to shredding by If-Match and queues `evs.shred`; the deletion id is the first 16 bytes of SHA-256("UR
  downgrade grace" || network_id || NDT ms). It re-reads the tier and head row before each move, so a payment mid-run
  keeps every unmoved repo.
- Never shred a repo `moving` or `arriving` (a migration's); wait for its outcome, bounded by a setting. The delete
  step waits while sidecar.yml's `reseed` or `restore_hold` is on (answer 21).
- A cluster's slot frees once its repos are shredded or held at phase 4; then the head row is copied into the holds
  that cover the network (`copyHeldAclHeadBeforeRemovalInTx`) and deleted, the network's sidecars' gkm objects
  (`gkmservice.DeleteSidecarObjects` for `gkm/kp/<sidecar>/` and `gkm/rk/<sidecar>`), `projrows/`, `proj/` and the
  `{acl_<id>}` keys are deleted, any object a hold covers deferred and queued again at the hold's expiry, and the
  grace columns cleared. The job's args carry its state, as the orphan job's do.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 -timeout 280s -tags sidecar_pending ./taskworker
  ./sidecarrestore ./model -run 'DowngradeGraceDelete|Orphan'`
- Commands: `cd sidecar && lowgo test -count=1 ./gkmservice/ -run DeleteSidecarObjects`, then landcheck
- They prove: `TestDowngradeGraceDeleteShredsEachRepoOnceAfterAKill`, `TestDowngradeGraceDeleteOneNetworkPerCluster`,
  `TestDowngradeGraceDeleteHoldStopsAtPhase4AndCopiesTheHead`,
  `TestDowngradeGraceDeleteRenewalMidRunKeepsUnmovedRepos`, `TestDowngradeGraceDeleteLeavesNoNetworkEvsState` (CC3
  after the grace, tombstones per section 8), gkmservice's `TestDeleteSidecarObjects` (FS-136's deletion, FI-31)
- Rows: FS-136.

### T30 `storage-grace-monitor`

**Repos.** server. **Milestone.** M2.

**After.** storage-grace-pass, gamma-m12-12. Gamma-m12-12 holds alert_classes.go and SIGNALS.md.

**Builds.** Monitor's grace signals.

DESIGN: §19.8's warn row, D-OPS-23.

**Files** (5).
- Change:
  `server/monitor/alert_classes.go`, `server/monitor/registry.go`, `server/monitor/SIGNALS.md`
- Create:
  `server/monitor/signal_downgrade_grace.go`, `server/monitor/signal_downgrade_grace_test.go`

**What the code must do.**
- Alert classes `downgrade-grace-deletion-late` (a network a day past its end with a repo not yet shredding),
  `downgrade-grace-warning-late`, `downgrade-grace-kind-unknown` and `downgrade-grace-unobservable`, each warning only
  while `downgrade_grace` is on; signal_evs_format2.go is the pattern.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./monitor -run DowngradeGrace`
- They prove: The signal's classes fire and clear on a fake clock.

**Shared lists.** server/monitor/alert_classes.go's alertClassKinds, server/monitor/registry.go's signal list.

### T31 `storage-log-server`

**Repos.** server. **Milestone.** M2.

**After.** main-merge-server, storage-log-sequencer.

**Builds.** Api's authorization log on the shared sequencer core: a refactor with no new behavior, so api and every
Community holder run one log code path.

DESIGN: §7.9's routes and Indexers rows, D-TEAM-34, D-EVS-74's log row, D-TEST-19's tier rule, FI-34.

**Files** (14).
- Change:
  `server/model/config_log_model.go`, `server/model/config_log_limit.go`, `server/model/config_log_tick.go`,
  `server/model/config_log_effects.go`, `server/model/config_log_retention.go`, `server/model/config_log_restore.go`,
  `server/model/config_log_reseed.go`, `server/model/config_log_tip_state.go`, `server/model/config_log_gate_read.go`,
  `server/model/config_log_redis.go`, `server/model/sidecar_admission_model.go`,
  `server/model/config_log_model_test.go`, `server/sidecart3/config_log.go`
- Create:
  `server/model/config_log_core_test.go`

**What the code must do.**
- `model.ConfigLogSequencer` becomes a thin wrapper `{core *sidecar.ConfigSequencer}` with `Core()`; every server-only
  check is a hook (`NewApiConfigLogSettings` builds them): the team tier, the write budget, `{acl_}e`, the Redis
  limiter, effects, activations, network_acl_head and BaseLanded. The DNS edge sync, the feature check and the
  forwarding host check stay in the controller.
- `Testing_ConfigLogBeforePut`/`AfterPut` give way to the core's barriers.
- `TestConfigLogSequencerRunsTheSidecarCore`: a source scan refuses any `PutIfNoneMatch` on a `ConfigEntryKey` outside
  the core, and the store suite, the adopt suite and the admission rows run on api's wrapper at T2 and T3.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./model/ -run
  'ConfigLog|ConfigReseed|SidecarAdmission|TheGatePath'`, the same with `-tags sidecar_localstack ./model/ -run
  Minio`, and `./api/ -run Admission`
- They prove: The existing ConfigLog, ConfigReseed, SidecarAdmission and gate-path tests pass unchanged;
  `RunConfigLogStoreSuite` and `RunConfigLogAdoptSuite` at T3 over MinIO (FI-34 at api)
- Rows: FS-135, FS-136.

### T32 `storage-log-adopt-server`

**Repos.** server connect. **Milestone.** M2.

**After.** storage-log-server, storage-tiers-server, outbound-answer-links, tls-signin-charge-api. The last two hold
server/api/api.go, route_authz.go and connect/api/bringyour.yml.

**Builds.** Api's adopt route and its Community answers: `POST /network/config/adopt` for an upgrade's first migration
and a renewal's hand-back inside a grace, and `409 local_store` on a Community network's log routes.

DESIGN: §7.9's upgrade, downgrade and handoff rows, D-TEAM-34, D-TEAM-36, D-EVS-80, D-TEAM-39, FI-34, owner decision
816's answer 20.

**Files** (10).
- Change:
  `server/controller/config_log_controller.go`, `server/api/handlers/network_config_handlers.go`, `server/api/api.go`,
  `server/api/route_authz.go`, `connect/api/bringyour.yml`
- Create:
  `server/model/config_log_adopt.go`, `server/model/config_log_adopt_test.go`, `server/model/network_log_local.go`,
  `server/model/network_log_local_test.go`, `server/controller/config_log_adopt_test.go`

**What the code must do.**
- `model.NetworkLogLocal(ctx, id) (local, inGrace bool, err)`, read fresh: local when the tier is free, or (question
  storage-plan-upgrade-before-adoption) the network is paid with no entry 0 at api and a Community-enrolled sidecar;
  in grace when the tier is free and a network_acl_head row stands.
- On a local network the log POSTs answer `409 local_store` (from NetworkDowngradeTime on too) and GET answers api's
  log only in a grace; base 1 is refused (`local_store`) for a network with Community-enrolled sidecars, since its
  Genesis comes with the first migration (D-EVS-80).
- `POST /network/config/adopt {genesis?, entries, rows, config_pushes}`, Client class, the body streamed through a
  Blob: with no entry 0 at api, `sidecar.VerifyConfigHandoff` plus the Genesis naming an untagged sidecar of the
  network's owner; with entry 0, only a renewal's continuation inside a grace through `VerifyContinuation` (question
  storage-plan-renewal-handback). Then `core.WriteRun`, network_acl_head and an `{acl_}v` INCR so gates load; a second
  adoption is refused. Who may call: an untagged, not read_only device client whose sidecar the run admits standing at
  its tip.
- A child-process working-set test for the upload path (the handoff's memory rule).

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./model/ ./controller/ -run 'Adopt|LogLocal|LocalStore'`
- They prove: The adopt suite at T3 (FS-135 and FS-136's log clauses: a log not chaining from its Genesis, a forged
  entry, a fork from a pin and a Genesis no client signed each refused with nothing written; a kill between verify and
  proj/ and between proj/ and the cache, then retry, giving one adoption; outside a grace a second adoption refused);
  `local_store` on the routes; the working-set test
- Rows: FS-135, FS-136.

**Shared lists.** server/api/api.go and route_authz.go's route tables, connect/api/bringyour.yml.

### T33 `storage-community-api`

**Repos.** server connect. **Milestone.** M2.

**After.** storage-log-adopt-server, storage-grace-pass, storage-grace-delete.

**Builds.** Api on Community (D-TEAM-38): the exchange checks no admission, enrollment answers no no_genesis,
`remove-client` takes a signed revocation, and gates learn a network is local.

DESIGN: §7.8's Community rows, §7.10's Community paragraph, D-TEAM-38, D-ACL-26, §8.9, FS-139, FS-128's server
clauses.

**Files** (13).
- Change:
  `server/oauth/exchange.go`, `server/oauth/exchange_scopes.go`, `server/oauth/exchange_test.go`,
  `server/model/network_client_owner_model.go`, `server/model/network_client_model.go`,
  `server/api/handlers/internal_gate_projection_handlers.go`, `server/controller/connect_acl_gate.go`,
  `server/model/network_acl_head_model.go`, `connect/api/bringyour.yml`, `server/sidecart3/acl_exchange_tier.go`
- Create:
  `server/model/network_client_remove_signed.go`, `server/model/network_client_remove_signed_test.go`,
  `server/api/sidecar_community_t3_test.go`

**What the code must do.**
- Exchange: on a local network no admission check; sockets, dns, certs and mail tokens to any active sidecar client
  with `proj_v` 0; evs and gkm audiences only in a grace, from api's last state.
- Enrollment answers no `no_genesis`, and a pre-approved key's `admission` is refused with `local_store` (no log at
  api to append to).
- `remove-client {signed}`: a Signed SidecarRevoke (or a MemberRevoke, or one inside an AuthorityProposal for a lapsed
  Team; question storage-plan-remove-client-signed) verified under the caller's binding key, the network and subject
  checked, the subject of the caller's member or the caller an Owner, Admin or IT admin by api's rows, `unpaired`
  refused; it runs `ApplyRemovalEffectsInTx` with a sidecar-kind subject so the identity turns revoked, and keeps only
  the admin event. An ephemeral reap on a local network revokes the identity too.
- The internal projection route answers a positive `local_store` marker to non-evs gate callers; `GetNetworkAclHeads`
  leaves out local networks in a grace (question storage-plan-gates-in-grace).

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./oauth/ ./model/ ./api/handlers/ ./controller/ -run
  'Exchange|Enroll|RemoveClient|InternalGate|AclHead'`, and `. -run Community`
- They prove: FS-139's server half and FS-128's server clauses at T3: api holds no proj/, projection row, {acl_} key,
  evs or gkm token for a Community network outside a grace; a revocation removes the client at once; a removed client
  is refused at connect, sockets and the edges
- Rows: FS-139, FS-128.

**Shared lists.** connect/api/bringyour.yml.

### T34 `storage-community-abuse`

**Repos.** server. **Milestone.** M2.

**After.** main-merge-server, design-merge-814, storage-community-api.

**Builds.** Productions and holds on Community reach only what URnetwork holds (D-ABUSE-9).

DESIGN: §21.9, D-ABUSE-9, §2.8 sock-1.

**Files** (2).
- Change:
  `server/model/abuse_production_model.go`, `server/model/abuse_production_model_test.go`

**What the code must do.**
- For a Community network outside a grace (no head row), the api-7, evs and gkm sections read "no store held"; a
  `sock-1` section lists the network's live registrations through `SocketStore`, Community only, at production time;
  `TestProductionAllowlistMatchesDesign`'s regex takes `sock`; a hold on a Community network covers only its rows.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./model -run 'AbuseProduction|ProductionAllowlist'`
- They prove: The production rows for a Community network, and the allowlist test against §21.9

### T35 `storage-restricted-session`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-wire, storage-daemon-core.

**Builds.** D-PROTO-25's restricted session: on Community a peer of the network that this side's store does not admit,
or a side with no state yet, holds a session for the store's pre-admission routes, the pairing route and (from M13a)
LISTENERS alone.

DESIGN: §6.4's Hello and its local-stores rule, D-PROTO-25, D-ACL-27, D-ACL-28's session shape.

**Files** (12).
- Change:
  `sidecar/rpc_identity.go`, `sidecar/rpc_admission.go`, `sidecar/rpc_admission_test.go`, `sidecar/rpc_pins.go`,
  `sidecar/rpc_peer.go`, `sidecar/rpc_subprotocol.go`, `sidecar/stream_listen.go`, `sidecar/stream_open.go`,
  `sidecar/stream_open_test.go`, `sidecar/sidecar_new_connect.go`
- Create:
  `sidecar/rpc_restricted.go`, `sidecar/rpc_restricted_test.go`

**What the code must do.**
- `SubprotocolEnv.RestrictedSessions func() bool`, true on Community (the storage component sets it through
  `Sidecar.SetRestrictedSessions`); a peer whose Hello checks 1-5 pass but whose admission does not stand, or with no
  state on this side, is `SubprotocolPeerIdentity.Restricted`, pinned by first use (`rpc_pins.go`), its ordinary pin
  replacing the first-use one once its admission verifies.
- Inline step 5b admits from a restricted peer only the Hello exchange, Ping, a StreamOpen whose target's `Listen`
  opted in (`StreamListenOptions{AcceptsRestricted: true}`), its streams' frames, LISTENERS (wired by
  storage-listeners-community) and answers to this side's calls; everything else PERMISSION_DENIED, INVALID or
  dropped; outbound calls and opens to a restricted peer are limited the same way. A restricted peer is never a
  HeadCheck witness. With the predicate off, Pro and Team are byte-identical to today.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 . -run 'Restricted|TestHello'`, then landcheck
- They prove: Restricted versus refused with the predicate off; a no-state joiner; the first-use pin and a changed
  key; every refused message type; the pin replaced once admitted
- Rows: FS-129, FS-148.

### T36 `storage-sockets-gate`

**Repos.** sidecar. **Milestone.** M5 (FS-139's sockets case).

**After.** storage-community-gates, storage-wire.

**Builds.** The sockets service's Community view: a network with no log registers, Finds and is admitted on membership
alone.

DESIGN: §9.10, D-SOCK-14's Community clause, §8.9, D-ACL-26, FS-139's sockets case.

**Files** (7).
- Change:
  `sidecar/socketsservice/gate_projection.go`, `sidecar/socketsservice/registrations.go`,
  `sidecar/sidecartest/socket_gate_fake.go`
- Create:
  `sidecar/socketsservice/gate_community.go`, `sidecar/socketsservice/gate_community_test.go`,
  `sidecar/socketsservice/registrations_community_test.go`, `sidecar/sidecartest/socket_suite_community_test.go`

**What the code must do.**
- `View` answers a `socketCommunityView` at position 0 for a network the gate reads as local: MayListen and MayDial
  allow when the caller's network is the name's, MayPublish allows (an edge Find passes for any live registration),
  PublishGrant answers nil, IdentityKey not found; `claimHolds` checks only the claim's body (the dialers verify its
  signature). The spent check, removed clients, the kill set and the bucket are unchanged; find.go needs no change
  (tickets carry policy_version 0 and no grant).

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 ./socketsservice -run Community && lowgo test -count=1 -tags
  sidecar_testhooks ./sidecartest -run TestSocketSuiteCommunity`, then landcheck
- They prove: A Community client registers, Finds and is admitted; another network's client denied; a spent network
  gets quota; a client removed at api refused while a revoked one still listed at api passes the gate
- Rows: FS-139.

### T37 `storage-listeners-list`

**Repos.** sidecar connect. **Milestone.** M5.

**After.** storage-wire, storage-sockets-gate, outbound-answer-links, tls-signin-charge-api. The last two hold
connect/api/bringyour.yml.

**Builds.** Sockets' listeners list (D-SOCK-21, D-SOCK-22): `POST /socket/listeners {name or name_token, cursor}`,
every client of the caller's own network listening on a name now, with each registration's mark and store_genesis,
checked by the caller before use.

DESIGN: §9.6's listeners list, D-SOCK-21, D-SOCK-22, D-TEAM-37's discovery, owner decision 816's answer 23, FS-149,
§19.5's W2 row.

**Files** (20).
- Change:
  `sidecar/socketsservice/service.go`, `sidecar/socketsservice/settings.go`, `sidecar/socketsservice/request.go`,
  `sidecar/socketsservice/store.go`, `sidecar/sidecartest/socket_store_fake.go`,
  `sidecar/sidecartest/socket_store_suite.go`, `sidecar/api_routes_socket.go`, `sidecar/api_routes_socket_test.go`,
  `sidecar/daemon_socket.go`, `sidecar/daemon_socket_test.go`, `sidecar/cli/cmd_socket.go`,
  `sidecar/cli/cmd_socket_test.go`, `sidecar/cli/UI.md`, `connect/api/bringyour.yml`
- Create:
  `sidecar/socketsservice/listeners.go`, `sidecar/socketsservice/listeners_test.go`, `sidecar/socket_listeners.go`,
  `sidecar/socket_listeners_test.go`, `sidecar/sidecartest/fault/fs149.go`, `sidecar/sidecartest/fault/fs149_test.go`

**What the code must do.**
- The route: authenticate; §19.11's gate for the caller's network; one bucket token per page before any work, then the
  fair queue; parse the name or token path (`parseSocketRequestName` takes `evs/store` in plaintext; a `<net>:` prefix
  or a ur/ name answers 400); read the page through an optional store interface
  `SocketListenersStore.ListListenerPage(ctx, callerNetwork, nameKey, cursor, ListenersPageCount)` (a store without it
  answers unavailable, failing closed); no projection read on any tier; edge callers denied.
- Each entry, per live lease: client and sidecar ids, listen_id, protocol, version, ALPN, app_mode, store_genesis,
  serving, draining and the Signed claim; never load, weight, ejection state or certified or ACME names; at most
  `ListenersPageCount` (1,024) a page, HSCAN-ordered with an opaque cursor as GET /socket/list pages (a reading,
  section 7).
- `Sidecar.ListSocketListeners(ctx, address)` follows every page, sending a blinded name as its newest token path,
  fetches `GET /sidecar/identity/<sidecar_id>` once per sidecar (kept a setting's time), verifies the binding and that
  its network, client and sidecar match the entry, verifies the claim under the binding's identity key and that it
  covers the name or token path, listen_id, protocol, app_mode and store_genesis, and drops an entry that fails: a
  listing is a hint, never trusted alone.
- Daemon method `socket.listeners` and `ur socket listeners <addr>`; `SocketsSettings.ListenersPageCount` and
  `ListenersMaxBodyByteCount`; warp's W2 row is storage-listeners-warp's.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 ./socketsservice -run 'Listeners|TestSocketsRoutesMatchOpenApi' &&
  lowgo test -count=1 . -run 'TestListSocketListeners|TestDaemonSocketListeners' && (cd cli && lowgo test -count=1 .
  -run TestSocketListeners) && lowgo test -count=1 -tags sidecar_testhooks ./sidecartest/fault -run Fs149`
- Commands: then landcheck
- They prove: FS-149 on T2 (all but the Redis failover, which storage-sockets-server runs on T3): only the network's
  own clients, live registrations alone, blinded names by the token path, a claim that does not cover its
  store_genesis refused, a removed client lists nothing, the bucket sheds a looping caller; the routes match
  bringyour.yml
- Rows: FS-149.

**Shared lists.** connect/api/bringyour.yml.

### T38 `storage-socket-service`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-listeners-list, storage-sockets-gate, prog-m13-17. Prog-m13-17 holds socketsservice/find.go.

**Builds.** The sockets service's half of `evs/store` (D-SOCK-17): built-in Store hooks, registration with no grant on
any tier, and a Find that names its holder.

DESIGN: §9.4, §9.5, §9.6, D-SOCK-17, §22.5's §9 row.

**Files** (11).
- Change:
  `sidecar/socketsservice/service.go`, `sidecar/socketsservice/hooks.go`, `sidecar/socketsservice/registrations.go`,
  `sidecar/socketsservice/find.go`, `sidecar/socketsservice/store.go`, `sidecar/socketsservice/scheduler.go`,
  `sidecar/sidecartest/socket_store_fake.go`, `sidecar/sidecartest/socket_store_suite.go`
- Create:
  `sidecar/socketsservice/namespace_store.go`, `sidecar/socketsservice/namespace_store_test.go`,
  `sidecar/socketsservice/find_store_test.go`

**What the code must do.**
- `NewSocketsService` registers built-in Store hooks: ValidateListen requires app_mode `network` or `island`, a
  32-byte store_genesis, the protocol `evs-store` and a sidecar caller of the name's network; registration runs a
  branch like ur/'s with no MayListen and no §8 grant on any tier (an upgraded network's leftover local store still
  serves), checking the claim body on a projection view.
- Find: `holder` required exactly on Store names; a non-edge caller in the same network; no dial or listener check;
  the spent check kept; Pick takes `SocketStorePickRequest.HolderSidecarId`, the scheduler filtering to that sidecar
  with no backup, and the engine re-checks the picked lease's SidecarId (no_listener otherwise, so a store that
  ignores the field fails closed); the ticket names `evs/store` with policy_version 0, no grant and no {svc_} pair.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 ./socketsservice -run Store && lowgo test -count=1 ./sidecartest -run
  TestFakeSocketStorePassesItsSuite`, then landcheck
- They prove: Holder required; of several holders only the named one gets a ticket; another network's caller and an
  edge caller denied; the fake store passes its suite
- Rows: FS-129.

### T39 `storage-socket`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-wire, storage-restricted-session, storage-socket-service, storage-service, prog-m13-16. Prog-m13-16
holds socket_listen.go and socket_admission.go; its T2 tests use FakeApi's Community exchange
(storage-community-gates), and the T3 run waits for storage-community-api.

**Builds.** The device's half of `evs/store` (D-SOCK-17, §11.13.1's socket and caller rows): the holder's listener and
serving loop, judging each caller by its stream's verified identity, and the dialer's transport, which carries evs's,
gkm's and the log's routes end to end with no token.

DESIGN: §9.9's `evs/store`, §11.13.1's access rows, D-SOCK-17, D-EVS-74, D-ARCH-5, D-QUOTA-15, §22.5's §9 row, FS-129.

**Files** (18).
- Change:
  `sidecar/socket_listen.go`, `sidecar/socket_admission.go`, `sidecar/socket_registrar.go`, `sidecar/socket_dial.go`,
  `sidecar/socket_find_client.go`, `sidecar/socket_registrar_test.go`, `sidecar/socket_admission_test.go`,
  `sidecar/socket_dial_test.go`
- Create:
  `sidecar/storage_listen.go`, `sidecar/storage_listen_routes.go`, `sidecar/storage_dial.go`,
  `sidecar/storage_wire.go`, `sidecar/storage_listen_test.go`, `sidecar/storage_dial_test.go`,
  `sidecar/storage_wire_fuzz_test.go`, `sidecar/storage_socket_net_test.go`, `sidecar/storage_socket_memory_test.go`,
  `sidecar/sidecartest/storage_socket_world.go`

**What the code must do.**
- Listen: `listenAs` gains a store branch reached only from `storage_listen.go`, setting the mark, store_genesis and
  `max_streams = Storage.ListenStreamCount`, calling no Authorize and needing no K_sock ring; the registrar signs
  store_genesis into the claim. Admission on `evs/store` alone takes a restricted Hello and asks the storage service's
  `StorageCallerClassifier`, an error rejecting DENIED; every other namespace refuses restricted peers.
- Serving: `NewStorageListener(args)` reads `StoreOpen` (version 1, kind 1 http or 2 hints) from early data; kind 1
  serves `http.Server{Handler, ConnContext: WithStorageCaller(...), IdleTimeout}` with HTTP/2 off, Authorization and
  Cookie stripped; each request re-classifies the caller at the tip and applies the access matrix
  (`StorageRouteScoped` for evs and gkm, `StorageRoutePreAdmission` for the log's routes and a member's recovery
  wraps, `StorageRoutePairing` for `POST /evs/v1/store/pair`, `StorageRoutePairedMail` for `/mail/v1/remote/`, 404 for
  anything unlisted); `Handle(pattern, access, handler)` registers the Sidecar's own routes (pairing, remote mail),
  never the keyless service's; `StoreChanged()` resets with RST_REVOKED the streams whose caller lost all access.
- Dial: `Sidecar.DialStoreHolder(ctx, holder, kind)` does the Find with `holder`, checks before OPEN that the verified
  sidecar is the holder and that the claim names `evs/store` with the expected mark and store_genesis, checks no
  listen grant, and sends the StoreOpen header; `NewStorageTransport` is an `http.RoundTripper` (`Proxy: nil`,
  `MaxConnsPerHost = Storage.StreamCount`, base URL `http://evs-store.invalid`) that strips Authorization so no token
  reaches a peer; `StorageHolderLink` makes the link offline with `ErrStorageHolderOffline` on no listener or no
  ACCEPT within its setting, redials at `HolderRetryInterval` doubling to `HolderRetryMaxInterval`, and `Retry()`
  redials at once; `DialPinned` serves pairing's reach (a pinned sidecar and token path, no grant check), kept here so
  socket_dial.go has one owner.
- Relayed bytes debit transfer through connect's existing same-network contract (D-QUOTA-15), and a direct path
  nothing; a child-process working-set test streams 64 MiB through the transport and the serving loop under 4 MiB.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run 'Storage(Listen|Dial|Wire|Socket)' &&
  lowgo test -run x -fuzz FuzzStoreOpen -fuzztime 10s .`, then landcheck
- They prove: §22.5's §9 row and FS-129's socket clauses on T2 and the Net with the real engine and the M2 storage
  service: the StoreOpen header and its refusals (fuzz), admission at the tip, the holder check, the away path on a
  fake clock; the service reached only over `evs/store`; an unadmitted caller gets only pre-admission routes, a
  revoked, parked or suspended one is refused as hosted evs refuses it; no Authorization reaches the holder and no evs
  or gkm token is minted; the working-set test
- Rows: FS-129.

### T40 `storage-socket-hints`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-socket, storage-service.

**Builds.** The store's hints on `evs/store` streams (D-PROTO-24's stream half, §6.8's Local stores): the holder
pushes the PushHints hosted evs and gkm would write, and the team positions, to each subscriber.

DESIGN: §6.8, §9.9's hints stream, D-PROTO-24, §22.5's "hints after a reconnect".

**Files** (8).
- Change:
  `sidecar/storage_dial.go`, `sidecar/push_state.go`, `sidecar/push_client.go`
- Create:
  `sidecar/storage_hints.go`, `sidecar/storage_hints_test.go`, `sidecar/push_holder.go`,
  `sidecar/push_holder_test.go`, `sidecar/storage_hints_net_test.go`

**What the code must do.**
- `StorageHintRouter` implements `sidecar.Push` as the held store's ServiceHost.Push: a per-client `ver` map with a 1
  h life as `{scp_<C>}ver` has, plus `team` from the log; at a stream's open a PushReset run, then PushHints with a
  per-stream seq, frames told apart by order (a reading, section 7); coalesced at 100 ms keeping the newest 64 bodies
  per topic; a bounded queue per subscriber whose overflow closes the stream, the next reset carrying what moved;
  every limit in `StorageHintSettings` inside `SidecarStorageSettings`.
- The dialer keeps one hints stream per holder, reopened on loss; `push_holder.go` adds a holder lane to the push feed
  with its own seq on the shared topic versions, never calling `/sidecar/sync/versions`, and the lane never lowers a
  durable `team`.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run 'StorageHint|PushHolder'`, then
  landcheck
- They prove: A lease's commit reaches a subscriber in under 2 s on a fake clock; a reconnect's reset carries what
  moved; overflow closes the stream; `team` never lowered
- Rows: FS-129.

### T41 `storage-listeners-warp`

**Repos.** warp. **Milestone.** M5.

**After.** storage-listeners-list, tls-signin-tlsedge-host. Tls-signin-tlsedge-host holds
warp/services/sidecar_blocks_test.go.

**Builds.** Warp's W2 row for `POST /socket/listeners`.

DESIGN: §19.5's W2 rows, D-SOCK-22.

**Files** (2).
- Change:
  `warp/services/sidecar-blocks/sockets.yml`, `warp/services/sidecar_blocks_test.go`

**What the code must do.**
- The sockets block's W2 row for `/socket/listeners` at 12,000 a minute with a burst of 3,000, beside
  `/socket/list`'s, and the blocks test holding it.

**Tests.**
- Commands: `cd warp && lowgo test -count=1 ./services -run '^TestSocketsBlockCarriesItsRows$'`
- They prove: `TestSocketsBlockCarriesItsRows`
- Rows: FS-149.

**Shared lists.** warp/services/sidecar-blocks/sockets.yml.

### T42 `storage-sockets-server`

**Repos.** server. **Milestone.** M5.

**After.** main-merge-server, storage-sockets-gate, storage-listeners-list, storage-socket-service.

**Builds.** Server's socket store for Community: the registration record's store_genesis, the listeners page and
Pick's holder filter, with FS-149's and FS-139's T3 halves.

DESIGN: §9.8, §19.7's sock rows, D-SOCK-22, FS-149, FS-139's sockets case.

**Files** (6).
- Change:
  `server/model/socket_store.go`, `server/model/socket_store_scripts.go`, `server/model/socket_store_test.go`
- Create:
  `server/socketshost/sockets_community_t3_test.go`, `server/socketshost/sockets_listeners_t3_test.go`,
  `server/socketshost/sockets_store_t3_test.go`

**What the code must do.**
- The positional record gains store_genesis (18 fields with the lease's three), taking care that 15 keeps meaning 12+3
  and that the Lua `parse_m` matches; `ListListenerPage` is an HSCAN of the group's `m:` fields filtered to live
  leases and sorted within the page, with an opaque cursor; Pick's holder is an ARGV filter by the lease's sidecar
  with no backup.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 -timeout 280s ./model -run '^TestSocketStore' &&
  ROOT/.stack/server-test.sh <server dir> -count=1 ./socketshost -run 'T3.*(Community|Listeners|Store)'`
- They prove: The store suite; FS-149's T3 half (a Redis failover, the oracle twin); FS-139's sockets half; the
  `evs/store` Find on one script
- Rows: FS-149, FS-139.

### T43 `storage-current-remote`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-current-store, storage-socket, storage-listeners-list, storage-socket-hints.

**Builds.** A device whose store another holds (D-ARCH-5, D-EVS-74): its clients reach the holder over `evs/store`,
its hints come from the holder's stream, and it switches stores only at a join or a completed move.

DESIGN: §11.13.1's socket, caller and join rows, §9.9, D-ARCH-5, D-TEAM-37, D-SDK-37, FS-129's client half.

**Files** (10).
- Change:
  `sidecar/sidecar_store_handle.go`, `sidecar/storage_current.go`, `sidecar/evs_http.go`, `sidecar/gkm_api.go`,
  `sidecar/storage_log_client.go`, `sidecar/evs_component.go`
- Create:
  `sidecar/storage_current_remote.go`, `sidecar/storage_current_switch.go`, `sidecar/storage_current_remote_test.go`,
  `sidecar/storage_current_switch_test.go`

**What the code must do.**
- The `evs/store` handle over `NewStorageTransport` with reachability from `StorageHolderLink` and hints into the evs
  component and gkm's hints; a dial failure maps to `*EvsHolderOfflineError{HolderId, Holder, Since}`
  (`ErrEvsHolderOffline`, code EVS_HOLDER_OFFLINE) in the evs, gkm and log clients.
- InUse switches only at a join or a move's completion, and follows 409 MOVED and `local_store_moved` only to the
  store the designation or the tier names, never to a holder a listing alone claims.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run
  'StorageCurrentRemote|StorageCurrentSwitch'`, then landcheck
- They prove: FS-129's client half: reads, pushes and subscriptions over `evs/store`; a forged or stale head, a head
  below a pin, a tampered segment and a forged statement refused as hosted evs's would be; the switch rules
- Rows: FS-129.

### T44 `storage-network-store`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-current-remote, storage-auth-reserve, storage-daemon-core, enc-m14-24. Enc-m14-24 holds
cli/cmd_indexer.go.

**Builds.** The network store's designation and joins (D-TEAM-35, D-TEAM-37): an Owner designates the store indexer,
and a device finds it by the listeners list, checks its Genesis against the listing's store_genesis and compares the
safety number before anything moves.

DESIGN: §7.9's Indexers, designate and join rows, §11.13.1's designate and join rows, D-TEAM-35, D-TEAM-37, §5.6's
safety row, FS-129.

**Files** (9).
- Change:
  `sidecar/config_indexer.go`, `sidecar/cli/cmd_indexer.go`
- Create:
  `sidecar/storage_join.go`, `sidecar/storage_join_test.go`, `sidecar/daemon_storage_designate.go`,
  `sidecar/daemon_storage_designate_test.go`, `sidecar/cli/cmd_indexer_store_test.go`,
  `sidecar/sidecartest/fault/fs129.go`, `sidecar/sidecartest/fault/fs129_test.go`

**What the code must do.**
- `Sidecar.DesignateIndexerSidecar(ctx, *IndexerDesignation{SidecarId, Scope, Services, Store, EnclaveId}, origin,
  check)` (today's `DesignateIndexer` names only this device), signed by an Owner's device; `ur indexer add --store`
  on its host, refused on app and browser builds; the Confirm method `storage.designate {subject, enclave}` for the
  sdk's `SetStoreIndexer`.
- Join: a device holding an island lists `evs/store` at each start, foreground and every `ListenersListInterval`,
  takes the listener marked `network`, dials its pre-admission routes with the entry's store_genesis, holds the Signed
  Genesis to it, and admits nothing until the person compares the safety number over that Genesis on both devices; a
  device paired with the designating device joins with no second comparison, its full admission replacing its bit-5
  one (after question storage-plan-same-id-readmission); a listing whose store_genesis does not match, a listener
  marked island, or none live joins nothing and shows the indexer offline.
- From M5 readers honor `IndexerSet.store`: the mode becomes network for every device once its join verifies; of
  several indexers only the first designated holds the store.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'StorageJoin|DaemonStorageDesignate|Fs129' && (cd cli && lowgo test -count=1 . -run IndexerStore)`, then landcheck
- They prove: FS-129's designation and join clauses on T2: refused designations; a forged listing stopped at the
  safety number; `local_store_moved` naming the new holder; the indexer offline with no network listener
- Rows: FS-129.

### T45 `storage-cache`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-current-remote, storage-caps, storage-migrate-keys.

**Builds.** The cache (D-EVS-76): a device whose store another holds caches what it reads and writes in its sealed
mirror, 2 GiB by default on phones and browsers and unbounded on desktops, evicting least-recently-used clean content
nothing pins, never a queued write, and reads from it while the holder is away.

DESIGN: §11.11's cache rows, D-EVS-76, D-CORE-24, FS-130's cache cases, FI-32's eviction clause.

**Files** (13).
- Change:
  `sidecar/evs_read.go`, `sidecar/evs_repo.go`, `sidecar/evs_mirror_layout.go`, `sidecar/evs_mirror.go`,
  `sidecar/evs_mirror_coverage.go`, `sidecar/evs_upload.go`, `sidecar/evs_settings.go`
- Create:
  `sidecar/evs_mirror_cache.go`, `sidecar/evs_read_offline.go`, `sidecar/evs_mirror_cache_test.go`,
  `sidecar/evs_read_offline_test.go`, `sidecar/evs_mirror_cache_probe_test.go`,
  `sidecar/sidecartest/fault/fs130_cache_test.go`

**What the code must do.**
- A sealed, paged index of size, coarse last access and pin reasons; LRU eviction of clean, unpinned segments, inline
  records and slot copies, never a queued write; `CacheUsage()` and `SetCacheCap()`; what a full sync holds stays
  pinned; cache-only objects count for no mirror coverage; written segments stay cached.
- `EvsReadArgs.NoWait`: reads come from the cache verified as fetched and as of pins; a no-wait caller gets
  `ErrEvsHolderOffline` for content it lacks, others wait for the holder. Community only: on Pro and Team the mirror
  keeps its rules.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'EvsMirrorCache|EvsReadOffline|Fs130Cache'`, then landcheck
- They prove: FS-130's cache cases: reads served from the cache with the holder away, an uncached read waiting and
  showing "on I, offline", eviction past 2 GiB never touching a pinned file or a queued write; the cache's working-set
  probe
- Rows: FS-130, FI-32.

### T46 `storage-queue`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-cache, storage-migrate-clash, storage-revoke-at-api.

**Builds.** The write queue (§11.11's queue and settle rows): every push a device makes while its holder is away is
journaled, never evicted, delivered in order once the holder is back with conflicts settling as evs's version checks
settle them, a revocation first; and S14 (EVS1-M5-01).

DESIGN: §11.11's queue and settle rows, D-EVS-76, D-SDK-37, D-MCP-36's device half, §7.10's queued revocation, FS-130,
FI-32, §22.7's S14 (sidecartest/scenario.go, owner task EVS1-M5-01).

**Files** (21).
- Change:
  `sidecar/evs_write.go`, `sidecar/evs_push.go`, `sidecar/evs_deposit.go`, `sidecar/evs_local_receive.go`,
  `sidecar/evs_local_publish.go`, `sidecar/identity_pending.go`, `sidecar/evs_client.go`, `sidecar/evs_component.go`,
  `sidecar/evs_settings.go`, `sidecar/sidecartest/fault/gate_m5.go`
- Create:
  `sidecar/evs_queue.go`, `sidecar/evs_queue_deliver.go`, `sidecar/evs_queue_read.go`, `sidecar/evs_queue_test.go`,
  `sidecar/evs_queue_deliver_test.go`, `sidecar/evs_queue_probe_test.go`, `sidecar/sidecartest/fault/fs130.go`,
  `sidecar/sidecartest/fault/fs130_test.go`, `sidecar/sidecartest/fault/fi32.go`,
  `sidecar/sidecartest/scenario_s14.go`, `sidecar/sidecartest/scenario_s14_test.go`

**What the code must do.**
- `evs_queue.go` (every leg but ios_extension; phones need it, the git journal being desktop-only): records with
  queue_id, seq, kind (file write, deposit, record entry, outbox write, git update), a sealed content Blob, base
  (IfVersion or `queued:<id>`), effect_key and provenance, SENT attempts as the journal keeps them.
- Delivery: pending revocations first, then pushes in order, each sealed to the generation then current; PATH_CONFLICT
  kept against its queue_id and raising evs_conflict; git's 412 TIP to settle; a refused repo keeping its code; after
  a restart outcomes resolve from history, so no statement is sent twice. Reads show `queued:<id>` as the newest
  version. `EvsWriteResult.Queued{QueueId, Count}`; `QueueLookup(effectKey)`, `QueueStatus()` (the quiet sync status
  "N changes waiting for <holder>", never the bar).
- On Community with the holder unreachable, log statements answer `EVS_HOLDER_OFFLINE`, but a SidecarRevoke, which
  stays pending and goes first (a revoke past its `not_after`, question storage-plan-queued-revoke-expiry); a shared
  ref offline is accepted as an owned ref is.
- S14 (owner task EVS1-M5-01, registered in scenario.go by the design merge): F14, a Community device's write to the
  network store over `evs/store`, and the same write queued while the holder is away, run under the privacy harness
  and the schema guard; FI-32's oracle is bound here.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/... -run
  'EvsQueue|Fs130|Fi32|S14'`, the probe alone, then landcheck
- They prove: FS-130 and FI-32 (ApplyThenDrop on each delivery; D killed between queuing and delivery; I killed after
  a commit before its answer; each push committing once; a week offline with 10,000 changes); the queue's working-set
  probe; S14 on T2
- Rows: FS-130, FI-32.
- Ledger task: EVS1-M5-01 (question storage-plan-task-ids).

**Shared lists.** sidecar/sidecartest/fault/gate_m5.go (registration lines).

### T47 `storage-record-community`

**Repos.** sidecar. **Milestone.** M2 (ready for M3's record freeze).

**After.** storage-migrate-clash, storage-queue, storage-record-v3-read. And the owner's Blobs commit.

**Builds.** RecURd's logs in a Community store (D-RECORD-16): a member's vault merged as a singleton, its entries
keeping their log ids, bytes, signatures and chains in a stream EvsMoved closes, and a writer away from its holder
pushing from its write queue.

DESIGN: RECORD.md's D-RECORD-16 and section 4.1, §11.12's vault row, D-EVS-82, FS-133's vault case, FS-132.

**Files** (10).
- Change:
  `sidecar/record_ingest.go`, `sidecar/record_reader.go`, `sidecar/record_seam.go`, `sidecar/record_evs.go`,
  `sidecar/record_writer.go`, `sidecar/sidecartest/fake_record_streams.go`,
  `sidecar/sidecartest/record_streams_suite.go`
- Create:
  `sidecar/record_merge.go`, `sidecar/record_merge_test.go`, `sidecar/sidecartest/fault/fs133_vault_test.go`

**What the code must do.**
- The engine's merge for a member's vault (`RegisterStorageMerge`): every source entry, unconsumed deposits included,
  written in time order as a deposit on a merge-only ref (`ur/<sidecar_id>/merge/<migration_id>`), keeping its bytes,
  signature and chain under a new key slot; an erased entry stays erased; an R log has no merge (keep both or skip).
- Ingest step 2 accepts the source log_id and step 3 judges no pin only for deposits on the merge ref, filed in a
  stream of their own that the merge's EvsMoved closes; reader steps 2 and 3 do the same; a source log_id anywhere
  else is refused with an alarm.
- The writer keeps journaling and sealing while the holder is away: a queued push is neither delivered nor failed, no
  seq burned, no alarm raised.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'TestRecord(Vault|Merged|Source|Merge|WriterAway)|Fs133Vault'`, then landcheck
- They prove: `TestRecordVaultMergeKeepsEveryEntryInTimeOrder`, `TestRecordMergedEntryReadsWithSourceLogIdAtNoPin`,
  `TestRecordSourceLogIdOutsideAMergeStreamRefused`, `TestRecordMergeKeepsErasedEntriesErased`,
  `TestRecordWriterAwayFromHolderKeepsOrder`, FS-133's vault case
- Rows: FS-133, FS-132.

### T48 `storage-moves`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-queue, storage-network-store, storage-export-import, storage-daemon-migrate.

**Builds.** Migrations into and out of the network store (§11.13.1's moves): the designating island's whole move, the
other islands' merges, a store move, a store indexer's removal, the hosted store to and from it, and a lost holder's
recovery, with the driver and mover apart.

DESIGN: §11.13.1's designate, move, driver and lost-holder rows, D-EVS-77, D-EVS-81, D-TEAM-36, D-TEAM-42 (owner-open
part: a removal down to one device), FS-132's M5 cases, FS-142's planned move, FS-138's lost-holder twin.

**Files** (11).
- Change:
  `sidecar/storage_migrate.go`, `sidecar/storage_migrate_pending.go`, `sidecar/evs_reseed.go`
- Create:
  `sidecar/storage_migrate_remote.go`, `sidecar/storage_migrate_designate.go`, `sidecar/storage_migrate_removal.go`,
  `sidecar/storage_recover.go`, `sidecar/storage_migrate_remote_test.go`, `sidecar/storage_migrate_removal_test.go`,
  `sidecar/storage_recover_test.go`, `sidecar/sidecartest/fault/fs132_network_test.go`

**What the code must do.**
- The driver and mover split over `evs/store` (question storage-plan-migration-driver): a store route the mover's
  Sidecar answers, the driver performing its signed steps against the destination itself; the mover moves only repos
  it holds admin on and names the rest.
- Designation: the designating island moves whole to the indexer, then every other island shows the bar (reasons
  designated, store_moved, store_removed, holder_stopped, holder_lost).
- Removal to one device: the store moves whole to the chosen device's island; the other devices' islands are built
  from their write queues, each repo taken from the cache as a merge with a boundary. D-TEAM-42's part the owner holds
  open, re-admitting the other devices with bit 5 in place of their full admissions, sits behind
  `Sidecar.FilePairedAdmission`, which this track does not call: until the owner answers, the other devices end as
  unpaired islands that may pair again by the ordinary route (the closed direction).
- `storage_recover.go` (D-EVS-81): the wizard names a new holder, the newest export imported whole, the holder's
  reseed gate on, devices' retained log runs and their mirrors and caches re-seeded to it, the IndexerSet with store
  filed after.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'StorageMigrate(Remote|Removal)|StorageRecover|Fs132Network'`, then landcheck
- They prove: FS-132's M5 cases (an island into the network store, a store move, the removal, the network store to and
  from hosted), each killed at every step; FS-142's planned move; FS-138's lost-holder twin
- Rows: FS-132, FS-138, FS-142.

**Simplification of 2026-12-02** (COMPUTE-PLAN.md's section; the queue carries the same): D-TEAM-42's removal clause declined (QD-1682): the other devices end unpaired and re-pair by the ordinary route; `Sidecar.FilePairedAdmission` is not built.

### T49 `storage-headcheck-community`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-restricted-session, storage-auth-reserve, storage-socket, storage-current-remote.

**Builds.** HeadCheck on Community (D-PROTO-23, D-PROTO-26): auth rows, vetoes and proven or unverified pins pass only
between two sidecars of one store, the holder among the witnesses, so a holder that shows two devices different logs
is caught.

DESIGN: §6.4's HeadCheck, D-PROTO-23, D-PROTO-25, D-PROTO-26, FS-140, FI-10.

**Files** (9).
- Change:
  `sidecar/rpc_headcheck.go`, `sidecar/rpc_headcheck_state.go`, `sidecar/rpc_headcheck_sources.go`,
  `sidecar/rpc_headcheck_witness.go`, `sidecar/rpc_headcheck_rounds.go`, `sidecar/rpc_peer_session.go`,
  `sidecar/sidecartest/headcheck_fakes.go`
- Create:
  `sidecar/sidecartest/fault/fs140.go`, `sidecar/sidecartest/fault/fs140_test.go`

**What the code must do.**
- `HeadCheckPeer.OtherStore`, set for a restricted peer or a bit-5 one: such peers get no auth, vetoes, proven or
  unverified pins, are never witnesses and are left out of rounds; the validator accepts a nil auth from them alone.
  The auth source follows the store's log routes through the current store (D-PROTO-23). FS-140's lying holder is two
  sequencer cores showing D and P different entries at n+1.

**Tests.**
- Commands: `cd sidecar && lowgo test -tags sidecar_testhooks -count=1 . ./sidecartest/fault/ -run
  'HeadCheck.*Store|Fs140'`, then landcheck
- They prove: FS-140 on T2: FORK with both A_{n+1} and head_alarm; withholding proven through a third device; a log
  below a pin refused as a rollback; an honest holder's devices witness one another; an island's device compares no
  other island's log
- Rows: FS-140, FI-10.

### T50 `storage-pair-route`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-daemon-core, storage-bridge-derive, storage-auth-reserve, storage-socket, storage-listeners-list,
storage-restricted-session, storage-revoke-at-api. Storage-revoke-at-api changes identity_act.go first.

**Builds.** Pairing of islands (D-TEAM-41, decided; D-TEAM-42's mechanics; D-ACL-29; D-TRUST-13): both devices show
one pairing number, each island admits the other device with bit 5 only once both persons confirmed, reach answers
carry only what reach needs, unpairing ends both directions, and a designation retires every pairing.

DESIGN: §7.9's pair, unpair and retire rows, §11.13.1's pair row, §5.6's pairing number, §5.8's storage.pairings, pair
and unpair, D-CORE-27, D-TEAM-41, D-TEAM-42, D-ACL-29, D-TRUST-13, FS-148.

**Files** (19).
- Change:
  `sidecar/storage_component.go`, `sidecar/storage_status.go`, `sidecar/identity_act.go`
- Create:
  `sidecar/identity_pairing_number.go`, `sidecar/identity_pairing_number_test.go`, `sidecar/storage_pair.go`,
  `sidecar/storage_pair_route.go`, `sidecar/storage_pair_reach.go`, `sidecar/daemon_storage_pair.go`,
  `sidecar/cli/cmd_pair.go`, `sidecar/storage_pair_test.go`, `sidecar/storage_pair_route_test.go`,
  `sidecar/storage_pair_reach_test.go`, `sidecar/daemon_storage_pair_test.go`, `sidecar/cli/cmd_pair_test.go`,
  `sidecar/sidecartest/pairing_net.go`, `sidecar/sidecartest/pairing_net_test.go`,
  `sidecar/sidecartest/fault/fs148.go`, `sidecar/sidecartest/fault/fs148_test.go`

**What the code must do.**
- `PairingNumber(networkId, keyA, keyB)` in an untagged identity file (§22.5 wants its vector on every leg): SHA-256
  over the pairing label, 0x00, the network id and both identity keys in byte order, shown in the safety number's
  format; computed on each side from the keys the stream's Hello verified, never sent.
- Opening pairing (`PairingOpenTimeout`) registers `evs/store` marked `island`; candidates are the listeners list's
  online island entries other than this device; an offer dials the peer's `evs/store`. The handler, mounted with
  `StorageRoutePairing` and answered by the Sidecar, never the keyless service, takes `offer`, `confirm` and `cancel`
  only while pairing is open, refuses a client api lists as tagged (question storage-plan-pair-tagged-client) and
  answers `STORAGE_REFUSED` on Pro, Team or a network store; route bodies are JSON (section 3).
- Confirm signs this island's `SidecarAdmit{bit 5}` through the act runner with presence where a key is live, holds it
  in memory and files it only once the peer confirmed too (a held act: sign, keep, post on demand); a kill before
  filing leaves nothing; a mismatch cancels both. Reach answers carry the derived address and its i, the subnet routes
  the island's policy lets the asker use and the token paths of each listened name it lets the asker dial (both paths
  through a K_sock rotation), never K_sock, a key, the config or the policy.
- Unpair files `SidecarRevoke{unpaired}` in this island, never calling remove-client, and hands it by the route's
  `unpair` form, retrying; the receiving device refuses the peer locally at once and files its own revocation at its
  person's answer (question storage-plan-unpair-in-turn). Pairings read retired once a store indexer is designated; no
  pairing while a network store exists; a browser island pairs with none.
- Methods `storage.pairings` (plain), `storage.pair` and `storage.unpair` (Confirm, with `.begin` and `.finish` for a
  remote app's presence key); `ur pair add [<device>]`, `ur pair rm <device>`, `ur pair ls`; island-pairing names
  avoid today's `Pair` and `pair` (the app-daemon pairing of CORE-M8-02).

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/... -run
  'PairingNumber|StoragePair|DaemonStoragePair|PairingNet|Fs148' && (cd cli && lowgo test -count=1 -tags
  sidecar_testhooks . -run TestUrPair)`, then landcheck
- They prove: The state machine on a fake clock (an unconfirmed offer admits nothing, a mismatch cancels both, a
  substituted key gives different numbers, a kill before filing leaves no admission); the tagged and Pro refusals; the
  reach answer's fields alone; unpair's hand-off; FS-148's CLI pairing and reach on T2 with D and E paired and U
  unpaired; the pairing-number vector
- Rows: FS-148.

### T51 `storage-bridge-paired`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-pair-route, storage-bridge-derive.

**Builds.** Routing to paired devices (D-BRIDGE-29): each paired peer's reach answer checked as a derivation of its
verified id, its /32 and routes routed through its own client, never another sidecar of that island.

DESIGN: §17.8's On Community, D-BRIDGE-29, D-BRIDGE-30 (owner-open), FS-148's bridge clauses.

**Files** (6).
- Change:
  `sidecar/bridge_compile_local.go`, `sidecar/bridge_compile_rows.go`, `sidecar/bridge_file.go`,
  `sidecar/bridge_daemon.go`
- Create:
  `sidecar/bridge_community_paired.go`, `sidecar/bridge_community_paired_test.go`

**What the code must do.**
- `BridgeCompileLocal.PairedPeers`: an address must be derivation i of the peer's verified, bit-5-admitted sidecar id;
  the peer's /32 and routes through its own client; its own island wins an overlapping prefix (dropped and reported)
  and the earlier pairing an identical one; the private name maps to the derived address; a meeting moves the greater
  sidecar_id to its next derivation as its island's admin assignment, the old address draining. `bridge_compile.go` is
  not touched (enc-m14-24 holds it).

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run TestBridgePaired`, then landcheck
- They prove: Paired routes; an overlap dropped; no route to the other island's sidecars; a meeting moving the greater
  id; a forged address refused
- Rows: FS-148.

### T52 `storage-mcp-community`

**Repos.** sidecar. **Milestone.** M5 (its store field and island approvals belong to M2's scope).

**After.** storage-queue, storage-pair-route, storage-daemon-core.

**Builds.** MCP on Community (D-MCP-36 to D-MCP-38): the evs tools report the store, read the cache with `offline`
while the holder is away and queue writes with a queue_id, and no tool performs a storage or cloud act.

DESIGN: §16.5's offline row, §16.6, D-MCP-36, D-MCP-37, D-MCP-38, D-MCP-39, FS-148's MCP clauses, FS-139.

**Files** (13).
- Change:
  `sidecar/mcp/tools_evs.go`, `sidecar/mcp/resources_evs.go`, `sidecar/mcp/result.go`, `sidecar/mcp/tool.go`,
  `sidecar/mcp/errors.go`, `sidecar/mcp/tools_evs_test.go`, `sidecar/record_gate_spend.go`,
  `sidecar/sidecar_types.go`, `sidecar/evs_lookup.go`
- Create:
  `sidecar/mcp/catalog_storage_test.go`, `sidecar/mcp/tools_evs_community_test.go`,
  `sidecar/record_gate_spend_holder_test.go`, `sidecar/sidecartest/approval_island_test.go`

**What the code must do.**
- `evs_repos` returns a read-only `store {mode, holder, reachable, queued, full, grace}` from `SidecarStorageState`; a
  catalog test fails if any design or registered tool name, or any `McpToolNetwork` method, is a storage, pairing,
  migration, export, import, cap or cloud act (D-MCP-37, D-MCP-39).
- Reads use `EvsReadArgs.NoWait`: a cache hit adds `offline {holder, since}` to the envelope through a context note
  the root fills; a miss answers UNAVAILABLE, retryable, `EVS_HOLDER_OFFLINE {holder}`, at once; `evs_write` and
  `evs_delete` answer `queued` with `queue_id` and the queue's count; a later write may name a queued change as its
  base through an additive `base_queue_id` (question storage-plan-mcp-queued-base); a delivery conflict raises
  evs_conflict; `metered_bytes` from the read's relayed count.
- Spend step 3: an effect implementing `SidecarEffectHolder` is refused retryably before its Reserve while the holder
  is unreachable, and after the Reserve stays uncertain until Lookup finds it delivered (`EvsWriteEffect` implements
  it). D-MCP-38: on an island a decision verifies against the requester's store alone, harness evidence holding where
  the island registered no presence key; a bit-5 device is not approval-capable. `tools_mail.go` is not touched.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 ./mcp/ -run 'Community|NoStorageOrCloud' && lowgo test -count=1 -tags
  sidecar_testhooks . ./sidecartest/ -run
  'TestApprovalSpend.*Holder|Uncertain|ApprovalOnAnIsland|ApprovalNoDecisionCrosses'`, then landcheck
- They prove: `TestMcpEvsReposReportsTheStore`, `TestMcpEvsReadOfflineFromTheCache`,
  `TestMcpEvsReadUncachedAnswersHolderOfflineAtOnce`, `TestMcpEvsWriteQueuesWithAQueueId`,
  `TestMcpEvsWriteBehindAQueuedBase`, `TestMcpEvsQueuedConflictRaisesEvsConflict`,
  `TestApprovalSpendRefusesBeforeReserveWhileHolderAway`, `TestApprovalSpendUncertainUntilDelivered`,
  `TestMcpCatalogHasNoStorageOrCloudTool`, `TestApprovalOnAnIslandTakesHarnessEvidence`,
  `TestApprovalNoDecisionCrossesAPairing` (no FS row names D-MCP-36's answers; these are §22.5's §16 row)
- Rows: FS-148, FS-139.

### T53 `storage-community-tls`

**Repos.** sidecar server. **Milestone.** M5.

**After.** storage-sockets-gate, storage-socket-service, storage-socket, storage-sockets-server, prog-m13-17. And the
answer to storage-plan-tls-grant-expiry, which needs a sock-1 row through design/source.

**Builds.** Community's `tls/` endpoints without grants (D-TLS-16's sockets part, D-SOCK-19): any sidecar client may
publish, endpoints counted by live registrations against the tier's tls_endpoints, the time box from the
registration's stated expiry.

DESIGN: D-TLS-16, D-SOCK-19, §13.9's Community row, §9.5.

**Files** (13).
- Change:
  `sidecar/socketsservice/namespace_tls.go`, `sidecar/socketsservice/store.go`,
  `sidecar/sidecartest/socket_store_fake.go`, `sidecar/sidecartest/socket_store_suite.go`, `sidecar/socket_api.go`,
  `sidecar/sidecartest/socket_api_rows_test.go`, `sidecar/socket_registrar.go`, `sidecar/socket_listen.go`,
  `server/model/socket_store.go`, `server/model/socket_store_test.go`
- Create:
  `sidecar/socketsservice/namespace_tls_community_test.go`, `sidecar/sidecartest/tls_suite_community_test.go`,
  `server/socketshost/tls_community_t3_test.go`

**What the code must do.**
- On Community the grant row passes any sidecar client of the network; the time box reads the registration's stated
  expiry, at most 7 days or 24 h on probation; `SocketStore.CountLiveNames(ctx, network, "tls/", exclude)` (an HSCAN
  MATCH over sock-4) refuses a new (host, port) at or past the tier's `tls_endpoints` and passes a renewal (a reading,
  section 7); the system publish takes no unit; a model reader of live tls/ names for D-ABUSE-9 (its consumer is
  storage-community-names).

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 ./socketsservice -run TlsCommunity && lowgo test -count=1 -tags
  sidecar_testhooks ./sidecartest -run TlsSuiteCommunity`
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./model ./socketshost -run 'SocketStore|TlsCommunity'`,
  then landcheck
- They prove: One endpoint passes and a second is refused; 8 days refused and 7 pass; an unverified network publishes
  nothing; T3 on Redis

### T54 `storage-community-names`

**Repos.** server. **Milestone.** M5.

**After.** storage-community-abuse, prog-m13-18, tls-signin-issuer, storage-community-tls. Prog-m13-18 and
tls-signin-issuer hold the abuse scan and published-names files.

**Builds.** Community's published hosts and zone records without grants: D-DNS-13's `*` and `@` while
network_verified, and the abuse scan's names from live tls/ registrations.

DESIGN: D-DNS-13, §12.7, D-ABUSE-9, D-TLS-16's published names.

**Files** (7).
- Change:
  `server/model/abuse_scan_model.go`, `server/model/tls_published_names.go`,
  `server/taskworker/tls_published_names.go`, `server/model/dns_zone_model.go`,
  `server/model/dns_edge_grants_model.go`, `server/taskworker/dns_edge_published.go`
- Create:
  `server/model/dns_community_test.go`

**What the code must do.**
- A Community network is one with no head row: its `*` and `@` get A and AAAA while network_verified, reconciled where
  `_mta-sts` is (`ReconcileNetworkZoneMailPolicyInConn`) and by the hourly pass, with no grant; in a grace the records
  stay grant-driven from the frozen projection.
- The abuse scan and published names take a Community network's hosts from `SocketStore`'s live tls/ registrations.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./model ./taskworker -run
  'DnsCommunity|AbuseScan|PublishedNames'`
- They prove: `TestDnsCommunityEdgeRecordsFollowVerification`, `TestDnsCommunityEdgeRecordsHourlyReconcile`, the
  scan's Community names

### T55 `storage-community-edge-login`

**Repos.** server. **Milestone.** M5.

**After.** storage-community-api, tls-signin-issuer, tls-signin-charge-api, prog-m13-18.

**Builds.** Edge login on Community, where no publish grant reaches api: the host need only be one of the network's
names, and visitor_pays comes from the front's request.

DESIGN: D-TLS-16's edge-login part, §7.8's edge login.

**Files** (3).
- Change:
  `server/oauth/edge_login.go`, `server/oauth/edge_login_source.go`, `server/oauth/edge_login_test.go`

**What the code must do.**
- For a local network `EdgeEndpoint` answers from the network's names alone, not a grant, and takes visitor_pays from
  the front's request; Pro and Team are unchanged.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./oauth -run 'Edge.*Community'`
- They prove: A Community endpoint signs in; Pro's twin still needs the grant

### T56 `storage-compute-history`

**Repos.** sidecar. **Milestone.** M5 (compute's M11 and M13a cases follow their tracks).

**After.** storage-queue, storage-daemon-core, prog-m13-03. Prog-m13-03 holds session_continue.go.

**Builds.** Compute's history and the Harness on Community (D-CTXH-13, D-HARN-17, D-CCTX-3): caps from the holder, the
Harness's evs and record tools answering offline naming the holder, and no hosted call for an island's or a network
store's sessions.

DESIGN: DESIGN-COMPUTE.md's D-CCTX-3, D-HARN-17, D-CTXH-13, §24.10.

**Files** (6).
- Change:
  `sidecar/session_cap.go`, `sidecar/session_storage.go`, `sidecar/session_continue.go`,
  `sidecar/harness_tool_evs.go`, `sidecar/harness_tool_record.go`
- Create:
  `sidecar/sidecartest/computetest/community_test.go`

**What the code must do.**
- D-CTXH-13: 24.10's caps take the store's size from its holder (`StoreBytes`, `CapBytes`, `DiskBytes`, `FreeBytes`),
  warning at 80% and stopping at 90% of the cap or, unbounded, of the disk, queued writes counted as pushed;
  D-HARN-17: the tools answer the offline error naming the holder, continue or fork only where the run's store is
  read; D-CCTX-3: no hosted evs or gkm call for Community sessions, agents or listeners. `harness_tool_continue.go`
  (harn-m14-03) and ur.io's island (M13a) follow later.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/computetest/ -run
  'Community|SessionCap'`, then landcheck
- They prove: The caps against a holder's status; the offline answers; no hosted call (computetest's Community cases)

### T57 `storage-compute-agents`

**Repos.** sidecar. **Milestone.** M5.

**After.** storage-migrate-clash, skill-m13-02, harn-m14-03. Skill-m13-02 holds agents_find.go.

**Builds.** The agents repo on Community (D-SKILL-13): an island's merge as the union, a taken name suffixed, and
replies naming the island until a store indexer gathers them.

DESIGN: DESIGN-COMPUTE.md's D-SKILL-13, §20.5's suffix.

**Files** (4).
- Change:
  `sidecar/agents_list.go`, `sidecar/agents_find.go`
- Create:
  `sidecar/agents_merge.go`, `sidecar/agents_merge_test.go`

**What the code must do.**
- The agents merge registered with the engine: the union of paths, a taken name getting the next free suffix with its
  card, status, summary and `agent/<name>` label moved; the skill's answers name the island.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run AgentsMerge`, then landcheck
- They prove: The merge's union and suffixes; the island note

### T58 `storage-mail-receiver`

**Repos.** sidecar. **Milestone.** M7.

**After.** storage-socket, storage-listeners-list, storage-queue, storage-migrate-clash, storage-mcp-community.
Storage-mcp-community changes sidecar_types.go first; this track avoids mail_component.go, which enc-m14-24 holds.

**Builds.** Community's one mail receiver (D-MAIL-17, D-MAIL-18): the holder of the store holding the mail repos
listens on `smtp/25/mx`, two registering at once settle by serving and then the lower sidecar_id, deposits land only
at the holder, and same-network deposits wait in the sender's queue.

DESIGN: §15.4, §15.5, §15.6, D-MAIL-17, D-MAIL-18, owner decision 816's answers 8 and 23, FS-137's receive and
one-receiver cases.

**Files** (19).
- Change:
  `sidecar/mail_receiver.go`, `sidecar/mail_component_receive.go`, `sidecar/mail_indexer.go`,
  `sidecar/mail_coverage.go`, `sidecar/mail_client.go`, `sidecar/mail_repos.go`, `sidecar/mail_session.go`,
  `sidecar/mail_deposit.go`, `sidecar/mail_send_local.go`, `sidecar/mail_send.go`, `sidecar/mail_settings.go`,
  `sidecar/sidecar_types.go`
- Create:
  `sidecar/mail_receiver_community.go`, `sidecar/mail_receiver_community_test.go`, `sidecar/mail_receiver_move.go`,
  `sidecar/mail_receiver_move_test.go`, `sidecar/sidecartest/mailworld/community.go`,
  `sidecar/sidecartest/fault/fs137.go`, `sidecar/sidecartest/fault/fs137_test.go`

**What the code must do.**
- `MailReceiverArgs.Community` (`ListListeners`, `Holder`, `Store`, `Alarm`): before listening the device must hold
  the current store, the store must hold the mail repos and the list of `smtp/25/mx` must show no other client of the
  network; right after registering it lists again; while not serving it withdraws if another listed device serves, or
  if neither serves and its own sidecar_id is the higher; a withdrawal closes the listener and persists a marker; a
  serving receiver never yields, re-lists every `MailCommunitySettings.RelistInterval` (1 h) and raises
  `mail_receiver_alarm{listed}` while two are listed; readers raise `listed` and `not_holder` alarms. The receiver's
  Problem text says why it does not run, so `passReceive` needs no edit.
- D-MAIL-18: the receiver deposits with `EvsDepositArgs.RequireHolder` (never queued; 451 when it is not the holder)
  and answers 250 once the deposit is durable; a same-network deposit queued in the write queue answers
  `MailSendQueued` with `WaitingFor`, the sent copy showing it waits.
- The receiver moves only with the mail repos' migration, through hooks registered with the engine
  (`RegisterStorageMigrationHook`): the new holder pre-posts its key during the copy rounds, the old receiver
  unlistens and retires its key at the cut-over, the new one listens once the list shows no other, the old copy freed
  after a last pass.
- Enable on Community: the holder of the current store creates the mail repos; a store with none never creates them
  while mail is enabled elsewhere, but through `MailClient.ChooseReceiverHere`, the person's confirmed act; the
  session's full check reads the store's cap; coverage counts a store indexer as `indexer`.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'TestMail(Receiver(Community|Move)|EnableCommunity|SameNetworkDepositWaits)|Fs137'`, then landcheck
- They prove: `TestMailReceiverCommunityRefusesWhileAnotherIsListed`, `...HigherIdWithdraws`,
  `...NewcomerWithdrawsForAServer`, `...ServingNeverYieldsAndAlarms`, `...WithdrawalPersists`,
  `TestMailReceiverMoveCutsOverWithTheMailRepos`, `TestMailEnableCommunityCreatesNothingElsewhere`,
  `TestMailSameNetworkDepositWaitsForTheHolder`; FS-137 on T2 (an offline receiver's temporary failure and the retry's
  arrival, 250 only once durable, PowerLoss after it losing nothing, the race, another network's deposit refused, a
  queued deposit landing once by push id)
- Rows: FS-137.

### T59 `storage-mail-merge-grace`

**Repos.** sidecar. **Milestone.** M7.

**After.** storage-mail-receiver, storage-migrate-clash, mail-archive-label, storage-grace-evs. Mail-archive-label
holds mail_view.go and MAIL-FORMAT.md.

**Builds.** Mail's merges and its device side of the graces: mailboxes and group inboxes unioned by message id,
mailcfg's addresses joined, and a grace's read-only hosted mail repos shown and waited on.

DESIGN: §11.12's mail and mailcfg merge rows, D-UI-6, D-MAIL-20, D-MAIL-21, FS-133's and FS-136's mail cases.

**Files** (15).
- Change:
  `sidecar/mail_ingest.go`, `sidecar/mail_view.go`, `sidecar/mail_config_write.go`, `sidecar/mail_send.go`,
  `sidecar/mail_outbox.go`, `sidecar/protocol/mail.proto`, `sidecar/protocol/MAIL-FORMAT.md`,
  `sidecar/testdata/mail/vectors.yml`, `sidecar/mail_vectors_test.go`
- Create:
  `sidecar/mail_merge.go`, `sidecar/mail_merge_test.go`, `sidecar/mail_grace.go`, `sidecar/mail_grace_test.go`,
  `sidecar/sidecartest/fault/fs133_mail_test.go`, `sidecar/sidecartest/fault/fs136_mail_test.go`

**What the code must do.**
- Merges registered with the engine: a mailbox's and group inboxes' union, each source message deposited on a
  merge-only ref carrying its source `IndexEntry`, labels kept and marked merged (question
  storage-plan-mail-merge-label), one already present by message id skipped; mailcfg's addresses joined, the
  destination's record kept where both hold one.
- In a grace, with the hosted mail repos read-only: ingest neither consumes deposits nor alarms and the view lists
  what waits; internet sends answer `MailSendInternetWaits` with no `o/` or sent-copy write; a chosen downgrade's
  receiver answers 452 from `storage_full`.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'MailMerge|MailGrace|Fs133Mail|Fs136Mail'`, then landcheck
- They prove: FS-133's mail case, FS-136's mail clauses, `TestMailMergeUnitesByMessageIdKeepingLabels`,
  `TestMailGraceShowsWaitingDeposits`, `TestMailGraceHoldsInternetSends`
- Rows: FS-133, FS-136.

### T60 `storage-mail-remote`

**Repos.** sidecar. **Milestone.** M7 (§23.4's M7 row: a daemon paired with the receiver reads its mail live).

**After.** storage-mail-receiver, storage-pair-route, storage-socket, storage-mcp-community, storage-mail-merge-grace.
And the owner's Blobs commit.

**Builds.** Remote mail on a device paired with the receiver (D-MAIL-19, decided; D-MAIL-22): one `POST
/mail/v1/remote/<call>` route per mail call on the receiver's `evs/store`, a sealed cache on the paired device,
`MAIL_ON_RECEIVER` on an unpaired one.

DESIGN: §15.4's paired mail, D-MAIL-19, D-MAIL-22, D-MCP-41, owner decision 816's answer 25, FS-148's mail case.

**Files** (19).
- Change:
  `sidecar/mail_read.go`, `sidecar/mail_inbox.go`, `sidecar/mail_client.go`, `sidecar/mail_send.go`,
  `sidecar/mail_coverage.go`, `sidecar/mail_host.go`, `sidecar/mail_settings.go`, `sidecar/mcp/errors.go`
- Create:
  `sidecar/mail_remote.go`, `sidecar/mail_remote_wire.go`, `sidecar/mail_remote_server.go`,
  `sidecar/mail_remote_client.go`, `sidecar/mail_remote_cache.go`, `sidecar/mail_remote_test.go`,
  `sidecar/mail_remote_server_test.go`, `sidecar/mail_remote_client_test.go`, `sidecar/cli/cmd_mail_place.go`,
  `sidecar/sidecartest/mailworld/paired.go`, `sidecar/sidecartest/fault/fs148_mail_test.go`

**What the code must do.**
- On a device whose store holds no mail repos, the reads and acts (list, list_address, read, read_message, unread,
  flags, aliases, alias create and delete, same-network send, status, coverage, changes, lookup) check the place
  first: paired with the receiver listed on `smtp/25/mx`, `POST /mail/v1/remote/<call>` over the receiver's store
  transport; unpaired, `MailOnReceiverError` naming the receiver where listed (a reading, section 7: the sdk resolves
  the name by client id).
- The receiver's route, mounted with `StorageRoutePairedMail` and answered by its own mail component, takes a bit-5
  paired peer alone, judges each call under its island's policy for that member's device (question
  storage-plan-remote-mail-subject), runs it as that device's act carrying the use's effect_key, writes into its own
  island, and streams bodies through Blobs; replies framed as a u32be length, the JSON, then the body.
- The paired device's sealed cache within its cache cap; reads while the receiver is away noting `offline`; an
  uncached read or any act answering `EVS_HOLDER_OFFLINE`, never queued; a change poll every 30 s while the mail view
  is open (no wake, the owner's open proposal); purged at unpairing, so remote mail ends at once; standing
  approved-recipient records not crossing a pairing (every non-member send asks, failing closed). Internet sends
  refuse until storage-mail-remote-send (M9). MCP maps `MAIL_ON_RECEIVER` as FAILED_PRECONDITION.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'TestMailRemote|Fs148Mail' && lowgo test -count=1 ./mcp/ -run MailToolsRemote`, then landcheck
- They prove: `TestMailRemoteReadsThroughThePairedReceiver`, `...OfflineServesTheCacheAndRefusesActs`,
  `...UnpairedAnswersMailOnReceiver`, `...RefusesAnUnpairedPeer`, `...UnpairEndsAtOnce`,
  `TestMcpMailToolsRemoteAndOnReceiver`, FS-148's mail case
- Rows: FS-148.

**Simplification of 2026-12-02** (COMPUTE-PLAN.md's section; the queue carries the same): QD-1684: a closed paired app is woken on new mail in v1 by T83, beside this track's poll.

### T61 `storage-sdk`

**Repos.** sdk sidecar. **Milestone.** M8 (D-SDK-37's offline answers usable from M5).

**After.** storage-daemon-migrate, storage-pair-route, storage-queue, storage-network-store, csurf-m14-01,
prog-m13-04, tls-signin-sdk. The last three hold sdk/sidecar.go.

**Builds.** The apps' storage surfaces (D-SDK-33, D-SDK-34, D-SDK-37, D-SDK-40), shaped as Team()'s view controller so
the UI developer's screens (ST1 to ST18, QD-1481) bind them; the apps' screens themselves are theirs.

DESIGN: §18.5's Storage(), Migrations() and Pairings(), §18.4's phone islands, D-SDK-33, D-SDK-34, D-SDK-36 (note),
D-SDK-37, D-SDK-40, DESIGN-UI.md ST1-ST18, FS-130's, FS-141's and FS-148's app-host cases, FS-147.

**Files** (21).
- Change:
  `sdk/sidecar.go`, `sdk/sidecar_events.go`, `sdk/sidecar_backend.go`, `sdk/sidecar_host_class.go`,
  `sdk/sidecar_evs.go`, `sdk/cgo/gen/gen.go`, `sdk/cgo/exports_gen.go`, `sdk/js/gen_types.go`,
  `sdk/js/src/generated/types.ts`
- Create:
  `sdk/sidecar_storage.go`, `sdk/sidecar_storage_types.go`, `sdk/sidecar_storage_migrations.go`,
  `sdk/sidecar_storage_pairings.go`, `sdk/sidecar_storage_folders.go`, `sdk/sidecar_storage_backup.go`,
  `sdk/sidecar_storage_engines.go`, `sdk/sidecar_storage_test.go`, `sdk/sidecar_storage_remote_test.go`,
  `sdk/sidecar_storage_pairings_test.go`, `sdk/sidecar_storage_backup_test.go`, `sdk/sidecar_storage_link_test.go`

**What the code must do.**
- `Sidecar.Storage()`: §18.5's calls (`Status`, `SetCap`, `SetCacheCap` with 0 none and -1 the class default,
  `SetStoreIndexer`, `Export`, `Import`, `SetFolders`, `SetBackup`; `Migrations()` with `List`, `Start`, `Resolve`,
  `Pause`, `Resume`) plus Team()'s shape: `State()` as JSON, `Refresh()`, `AddListener` woken by `storage` events;
  local backend over the core, remote over `storage.*` with every act sent confirmed.
- `Pairings()`: `Candidates`, `Open` (an explicit act, as `ur pair add` is), `Start`, `Confirm` (the presence signer,
  two calls remote), `Unpair`, `List`; `STORAGE_REFUSED` on Pro, Team, a network store and js.
- Phones (D-SDK-34): the island in StateDir's `store/`, served only while the role runs; the backup switch applied
  through a host seam `SidecarStorageBackupHost.ApplyBackup(storeRoot, included)` at each start and change (question
  storage-plan-phone-backup-seam), the app marking the directory; `sidecar_host_class.go` gives phones
  `Storage.CacheByteCount` 2 GiB, `OsBackup` true and `StorageEngines` (`sidecar_storage_engines.go`, `!ios_extension
  && !js`); an app pairs only while open.
- D-SDK-37: `EVS_HOLDER_OFFLINE` naming the holder; `Write`'s value `queued`; `CreateRepo` answering
  EVS_HOLDER_OFFLINE while the holder is away. D-SDK-36's browser islands (M13a) are a note only.
- `SidecarStorage`, `SidecarMigrations` and `SidecarPairings` join the C ABI's behavioral types and the js types; the
  ios_extension leg links no `storage_` file (sdk's link check).

**Tests.**
- Commands: `cd sdk && lowgo test -count=1 . -run TestSidecarStorage && lowgo test -count=1 ./cgo/gen/ -run
  'TestGeneratedArtifactsMatchCurrentSDKSurface|TestSidecarHandlesCrossWithEveryMethod|TestSidecarDataCrossesAsJson|TestNoSidecarTypeCrossesAsAnEmptyJsonShape'
  && (cd js && make check_types)`, and sdk's whole root package (`go test .`, never sdk/test.sh)
- They prove: Both backends against a fake core and a fake daemon; storage events through gomobile types and C-ABI
  JSON; the backup applied and switched (FS-147's T2 case on a fake backup service); FS-141's adapter cases; FS-148's
  Pairings through each adapter
- Rows: FS-130, FS-141, FS-147, FS-148.

**Shared lists.** sdk/cgo/gen/gen.go's behavioralTypes, the js types.

### T62 `storage-sdk-vpn`

**Repos.** sidecar sdk. **Milestone.** M8.

**After.** storage-daemon-core, storage-pair-route, storage-bridge-paired, lstn-m13-14, storage-revoke-at-api.
Lstn-m13-14 holds sdk/device_sidecar_channel.go.

**Builds.** A VPN component following its Community store (D-SDK-35): its sidecar role hands it the log past its pin,
each base's rows and head, the config repo's gkm objects and each paired peer's reach answer over an additive device
RPC, verified against its anchor as api's pages are.

DESIGN: §18.6's community row, D-SDK-35, owner decision 816's answer 15, FS-146.

**Files** (8).
- Change:
  `sidecar/bridge_forward.go`, `sdk/device_rpc_methods.go`, `sdk/sidecar_forward_setup.go`
- Create:
  `sidecar/bridge_forward_community.go`, `sidecar/bridge_setup_community.go`,
  `sidecar/bridge_forward_community_test.go`, `sdk/device_sidecar_channel_community.go`,
  `sdk/device_sidecar_channel_community_test.go`

**What the code must do.**
- The device RPC `ForwardingCommunity` (an optional channel interface, type-asserted; `DeviceRpcVersion` stays 3),
  carrying `DeviceRemoteForwardingCommunity{NetworkId, Entries, Rows, SignedGenesis, Heads, Gkm, Paired}` as proto
  bytes, bounded by `ForwardingCommunityPageByteCount`; the Forwarder takes page-fed readers for Projection, Heads and
  Gkm (question storage-plan-vpn-community-handoff) and paired peers into the compile; between runs it keeps its last
  state, so a narrowing applies at the role's next run while a revocation, through api's client removal, needs none.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run TestForwarderCommunity && (cd ../sdk &&
  lowgo test -count=1 . -run TestDeviceForwardingCommunity)`, then landcheck
- They prove: FS-146 (a narrowing at the next run; a revocation with no run; the Pro twin refused at the gates); a
  forged page refused; an older peer answering the method unknown; a child-process working-set probe handing a long
  log under 4 MiB
- Rows: FS-146.

### T63 `storage-mail-remote-apps`

**Repos.** sidecar sdk. **Milestone.** M8.

**After.** storage-mail-remote, sdk-mail-read, mailcal-m13-10, mail-archive-label, storage-sdk. The first three hold
sdk/sidecar_mail.go and the mail view; storage-sdk changes the sdk's shared files first.

**Builds.** The apps' remote mail (D-SDK-41): burners, vault entries, one-time codes, groups and people through the
receiver, and `GetMailPlace` telling the app where mail is.

DESIGN: D-SDK-41, §15.9, §18.5's SidecarMail, FS-148's app-host case, DESIGN-UI.md's "Mail is on <receiver>".

**Files** (12).
- Change:
  `sidecar/mail_burner.go`, `sidecar/mail_codes.go`, `sidecar/mail_client_apps.go`, `sidecar/mail_client.go`,
  `sidecar/mail_remote_wire.go`, `sidecar/mail_remote_server.go`, `sdk/sidecar_mail.go`, `sdk/sidecar_mail_book.go`,
  `sidecar/cli/daemon_mail.go`
- Create:
  `sdk/sidecar_mail_place.go`, `sdk/sidecar_mail_place_test.go`, `sidecar/sidecartest/fault/fs148_apps_test.go`

**What the code must do.**
- Burners (written into the receiver's island's mailcfg), vault, used-at, one-time codes, groups and people go remote;
  `GetMailPlace` returns `SidecarMailPlace{Mode, ReceiverId, Receiver, ReceiverOnline}`; the codes `MAIL_ON_RECEIVER`
  and `EVS_HOLDER_OFFLINE` in local and remote mode; the mail book's state carries "Mail is on <receiver>" with the
  Pair and store-indexer offers; daemon method `mail.place`.

**Tests.**
- Commands: `cd sdk && lowgo test -count=1 -run TestSidecarMailPlace .` and sdk's root package, `cd sidecar && lowgo
  test -count=1 -tags sidecar_testhooks ./sidecartest/fault/ -run Fs148Apps`, then landcheck
- They prove: `TestSidecarMailPlace*`, FS-148's app-host clauses (a burner made through the receiver)
- Rows: FS-148.

### T64 `storage-hints-wake`

**Repos.** sidecar server connect. **Milestone.** M8 (§6.15's M8 row; FS-129's phone clause).

**After.** storage-socket-hints, main-merge-server, outbound-answer-links, tls-signin-charge-api. The last two hold
api.go, route_authz.go and connect/api/bringyour.yml.

**Builds.** `POST /sidecar/hint` (D-PROTO-24): a holder asks api's push sender to wake a sleeping phone whose lease is
live and whose hints stream is closed, with the same content-free `evs:<repo_id>` hint.

DESIGN: §6.8, D-PROTO-24, §18.7's wakes, FS-129's phone clause.

**Files** (13).
- Change:
  `sidecar/storage_hints.go`, `server/api/api.go`, `server/api/route_authz.go`, `connect/api/bringyour.yml`
- Create:
  `sidecar/api_routes_storage.go`, `sidecar/api_routes_storage_test.go`, `sidecar/storage_backend_wake.go`,
  `sidecar/storage_backend_wake_test.go`, `server/controller/sidecar_hint_controller.go`,
  `server/controller/sidecar_hint_controller_test.go`, `server/api/handlers/sidecar_hint_handlers.go`,
  `server/model/sidecar_hint_model.go`, `server/model/sidecar_hint_model_test.go`

**What the code must do.**
- Sidecar: a live lease with no open stream batches `evs:` hints, newest version per (repo, target), waiting
  `retry_after_ms` on a 429; `SidecarApi.SidecarHint`.
- Server: 1 to 64 items `{sidecar_id, topic, version, kind}`, each topic an `evs:` topic in the form subscribers use
  (the 36-character UUID form today's code writes; section 8), a canonical decimal version, kind `EVS_HEAD_CHANGED`,
  no hint bytes; each target a client of the caller's network through sidecar_identity_binding, else that item 403;
  the hint script then the evs-class enqueue (api's waking HintWriter), answered per item; 600 items a minute per
  network through `{sq_}`, 429 with `retry_after_ms` past it; Client class on the strict_exp allowlist; the caller any
  sidecar client (question storage-plan-sidecar-hint-route). The push sender is unchanged; a woken device reopens its
  hints stream.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./controller ./model -run SidecarHint`
- Commands: `cd sidecar && lowgo test -count=1 . -run 'StorageWake|SidecarHint'`, then landcheck
- They prove: FS-129's phone clause, gated at M8-out (section 8): a sleeping phone woken through api's push sender by
  the content-free hint; the per-item refusals and the rate
- Rows: FS-129.

**Shared lists.** server/api/api.go and route_authz.go's route tables, connect/api/bringyour.yml.

### T76 `storage-mail-outbox`

**Repos.** sidecar. **Milestone.** M9.

**After.** storage-mail-remote, storage-queue, storage-mail-merge-grace.

**Builds.** The outbox in the current store (D-SMTP-24): o/, sent copies, or/ and p/ written through the write queue,
a desktop sending its own mail while the holder is away, and a prover host taking a phone's o/ only after its queued
or/ record committed at the holder.

DESIGN: §14.4's Community bullet, D-SMTP-24, D-MAIL-18's deposits at M9, FS-137's send and deposit cases.

**Files** (13).
- Change:
  `sidecar/smtp_outbox.go`, `sidecar/smtp_mailbox.go`, `sidecar/mail_smtp_mailbox.go`, `sidecar/mail_outbox.go`,
  `sidecar/mail_send.go`, `sidecar/mail_component_smtp.go`, `sidecar/smtp_prover_host.go`,
  `sidecar/mail_send_result.go`, `sidecar/mail_store.go`, `sidecar/sidecartest/smtp_mailbox_fake.go`,
  `sidecar/sidecartest/smtp_mailbox_suite.go`
- Create:
  `sidecar/sidecartest/mailworld/community_send.go`, `sidecar/sidecartest/fault/fs137_send_test.go`

**What the code must do.**
- Outbox writes go through the write queue; the read-back compares against the cache's sealed copy;
  `SmtpMailbox.WriteOutcomesAtHolder` (or an options argument) so a prover host starts or takes over a phone's o/
  entry only once its queued or/ record committed at the holder, never judging from the cache; the outbox effect
  implements `SidecarEffectHolder`; no hosted outbox write in a grace.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/... -run
  'SmtpOutbox|MailDesktopSends|SmtpMailboxSuite|Fs137Send'`, then landcheck
- They prove: FS-137's sends and deposits at M9-out (a deposit to a Community network with no receiver online waiting
  in its sender's outbox and landing once one is); `TestSmtpOutboxTakesOverOnlyAfterHolderCommit`;
  `TestMailDesktopSendsWhileHolderAway`; the shared mailbox suite
- Rows: FS-137.

### T77 `storage-mail-remote-send`

**Repos.** sidecar. **Milestone.** M9.

**After.** storage-mail-outbox, storage-mail-remote-apps.

**Builds.** Internet sends from a device paired with the receiver (owner decision 816's answer 25), with the owner's
open part of D-MAIL-22 (a paired desktop proving its own sends when the receiver is a phone) behind one function.

DESIGN: D-MAIL-22 (owner-open part), §14, §15.10, FS-148's send case.

**Files** (9).
- Change:
  `sidecar/mail_send.go`, `sidecar/mail_client.go`, `sidecar/mail_burner_reply.go`, `sidecar/mail_remote_wire.go`,
  `sidecar/mail_remote_server.go`, `sidecar/mail_remote_client.go`
- Create:
  `sidecar/mail_remote_prover.go`, `sidecar/mail_remote_prover_test.go`,
  `sidecar/sidecartest/fault/fs148_send_test.go`

**What the code must do.**
- Paired internet sends: the receiver queues an o/ entry it signs itself; `check_send` and `send_result` go remote.
- `MailRemoteSendMode` is `receiver_outbox` or `paired_proves` (the paired desktop runs `SmtpSender.Send` itself and
  the receiver files the sent copy and or/ by `file_sent` and `file_outcomes`). The choice is the single function
  `mailRemoteSendModeFor`, which answers `receiver_outbox` until the owner answers D-MAIL-22: with a phone receiver a
  send then waits queued for a prover host (closed, listed as incomplete). Both routes are built and tested.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . ./sidecartest/fault/ -run
  'MailRemoteProver|Fs148Send'`, then landcheck
- They prove: FS-148's send case with a desktop receiver; the phone-receiver case run under `paired_proves` in a test
  and left gated until the owner answers
- Rows: FS-148.

**Simplification of 2026-12-02** (COMPUTE-PLAN.md's section; the queue carries the same): D-MAIL-22's phone clause adopted (QD-1683): for a phone receiver `mailRemoteSendModeFor` answers `paired_proves` and the desktop proves its own sends; the queued wait for a prover host is not built; FS-148's phone-receiver case is no longer gated.

### T78 `storage-grace-team`

**Repos.** server sidecar. **Milestone.** M6.

**After.** storage-grace-delete, storage-grace-pass.

**Builds.** FS-51's storage legs for a lapsed Team: it falls to Community with 90 days, its Owners and Billing admins
are mailed, and its mail room is the Team limit.

DESIGN: owner decision 816's answer 18, §20.9, FS-51.

**Files** (3).
- Change:
  `server/model/network_downgrade_grace_pass_test.go`, `sidecar/sidecartest/fault/gate_m6.go`
- Create:
  `server/model/network_downgrade_grace_team_test.go`

**What the code must do.**
- `TestDowngradeGraceTeamRecipients` and the Team mail room, registered as FS-51's storage case.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 -tags sidecar_pending ./model -run DowngradeGraceTeam`
- They prove: FS-51's storage legs

### T79 `storage-compute-broker`

**Repos.** sidecar server. **Milestone.** M12a's surfaces on Community.

**After.** gamma-m12-09, storage-community-gates, storage-community-api, main-merge-server, outbound-answer-links,
tls-signin-charge-api. Gamma-m12-09 holds broker_authorize.go and controller/compute_ledger.go; the last two hold
route_authz.go.

**Builds.** The compute broker on Community (D-CACL-9): a caller is a client of the network counting to its owner,
with §16.5's defaults where no projection exists; budget raises refused there (question
storage-plan-compute-budget-raise).

DESIGN: DESIGN-COMPUTE.md's D-CACL-9, §16.5.

**Files** (9).
- Change:
  `sidecar/computeservice/auth.go`, `sidecar/computeservice/auth_state.go`,
  `sidecar/computeservice/broker_authorize.go`, `sidecar/computeservice/search_admit.go`,
  `sidecar/computeservice/ledger_budget_raise.go`, `sidecar/controller/compute_checkout.go`,
  `server/computehost/host.go`, `server/api/route_authz.go`
- Create:
  `server/computehost/community_test.go`

**What the code must do.**
- `ComputeCaller.Community`: the caller is the network's client, counting to the owner, with defaults instead of a
  projection; the charge and purchase routes take the network credential; the budget-raise route answers refused on
  Community, the devices' compute block binding instead.

**Tests.**
- Commands: `ROOT/.stack/server-test.sh <server dir> -count=1 ./computehost/ -run Community` and `cd sidecar && lowgo
  test -count=1 ./computeservice/ -run Community`, then landcheck
- They prove: The broker's Community callers at T3

**Shared lists.** server/api/route_authz.go.

**Simplification of 2026-12-02** (COMPUTE-PLAN.md's section; the queue carries the same): QD-1638 dropped GAMMA-M12-13 and the track gamma-m12-09; this track follows the fix track bal-overrun-charge-network (QD-1678), which changes broker_authorize.go and compute_ledger.go first.

### T80 `storage-listeners-community`

**Repos.** sidecar sdk. **Milestone.** M13a.

**After.** storage-restricted-session, lstn-m13-12, lstn-m13-14, storage-pair-route, storage-bridge-paired. And
design_unfenced_test.go's holders (a shared list here).

**Builds.** The listeners repo and D-ACL-28's listeners-only session on Community (D-LSTN-14, D-ACL-28, decided): an
island lists its own device's listeners, a peer's come by the live ask, and any enrolled device may read another
island's listener file and dial what its rules give every client.

DESIGN: §8's D-ACL-28, DESIGN-COMPUTE.md's D-LSTN-14, §26, FS-148's listeners-at-M13a clause, FS-133's listeners case.

**Files** (12).
- Change:
  `sidecar/listeners_ask.go`, `sidecar/listeners_view.go`, `sidecar/listeners_daemon.go`, `sidecar/listeners_list.go`,
  `sidecar/protocol/listeners.proto`, `sidecar/protocol/listeners.pb.go`, `sidecar/protocol/design_unfenced_test.go`,
  `sidecar/acl_compute_listeners.go`, `sdk/sidecar_listeners.go`
- Create:
  `sidecar/listeners_ask_restricted_test.go`, `sidecar/listeners_merge.go`, `sidecar/listeners_merge_test.go`

**What the code must do.**
- The ask server answers a restricted peer with the `file` view and `ListenersResult.asker_view = 3`
  (`{overlay_address, derivation_i, private_name, badges}`), never own-view or hidden entries; the asker takes a host
  as a restricted peer; the ACL's listener rules judge an unadmitted network client as "an other client of the
  network"; a D-ACL-28 dial's /32 is routed only while the viewer holds the host's answer (the bridge's flow admission
  for it is the bridge lane's, in `device/`, raised there).
- The listeners repo's merge (FS-133's listeners case) as the union, registered with the engine.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run
  'ListenersAskRestricted|ListenersMerge'`, then landcheck
- They prove: FS-148's listeners clause (a non-client gets nothing, an unpaired device the file view and asker_view
  alone); FS-133's listeners merge
- Rows: FS-148, FS-133.

**Shared lists.** sidecar/protocol/design_unfenced_test.go.

### T81 `storage-compute-programs`

**Repos.** sidecar sdk. **Milestone.** M13a.

**After.** prog-m13-01, prog-m13-11, prog-m13-15, prog-m13-16, prog-m14-01, storage-queue.

**Builds.** Programs on Community (D-PROG-11): a schedule's runner and a share's servers are the person's devices and
the enclaves that read the store, an island sharing from its own device alone.

DESIGN: DESIGN-COMPUTE.md's D-PROG-11, §29.

**Files** (2).
- Create:
  `sidecar/program_community.go`, `sidecar/program_community_test.go`

**What the code must do.**
- The island share host and its registering devices, the share sheet's serving device, and schedule runners read from
  the store or its cache while the holder is away; the files the programs' tracks leave are named when they land (none
  exists yet: `program*.go` is unbuilt today).

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run ProgramCommunity`, then landcheck
- They prove: The island share and a schedule run from the cache

### T83 `storage-mail-paired-wake`

**Repos.** sidecar server sdk. **Milestone.** M7 (with T60; added 2026-12-02).

**After.** storage-mail-remote, storage-hints-wake, storage-mail-remote-apps, main-merge-server. T64 builds `POST /sidecar/hint`, which this track extends; T63 holds the apps' mail files.

**Builds.** The owner's answer of 2026-12-02 (QD-1684, RESOLUTIONS.md simplify-mail-paired-wakes): "push-wake a closed paired app on new mail in v1 (mail-paired-wakes moves from Later into v1)". The receiver, filing new mail for a member, batches one content-free wake for each of that member's bit-5 paired devices whose hints stream is closed, through T64's route with a mail item (kind `MAIL_RECEIVED`, the member's mail topic, no sender, subject, count or id), coalesced per device to one a settings interval and never while its open view polls; the server wakes the app through api's push sender's mail class; the woken app runs the paired mail view's change poll once and composes its own notification from what it reads.

DESIGN: §15.4's paired mail, D-MAIL-19, D-PROTO-24, §6.8, §18.7's wakes; section 9's last item, now decided.

**Files** (8).
- Change:
  `sidecar/mail_remote_server.go`, `sidecar/storage_backend_wake.go`, `server/controller/sidecar_hint_controller.go`,
  `server/controller/sidecar_hint_controller_test.go`
- Create:
  `sidecar/mail_remote_wake.go`, `sidecar/mail_remote_wake_test.go`, `sdk/sidecar_mail_remote_wake.go`, `sdk/sidecar_mail_remote_wake_test.go`

**What the code must do.** As **Builds** says, every bound a settings field (QD-702). A new hint kind is server-visible: it needs §2.8's metadata row (I-18); if §2.8 holds none, raise a question and send the wake as `EVS_HEAD_CHANGED` on the member's mail topic meanwhile.

**Tests.**
- Commands: `cd sidecar && lowgo test -count=1 -tags sidecar_testhooks . -run 'MailRemoteWake'`; the hint controller's tests through `ROOT/.stack/server-test.sh`; sdk's root package (`go test .` in sdk, direct)
- They prove: a closed paired app woken once per interval on new mail; no wake while its view polls; nothing of the mail in the hint; the route's per-item refusals and rate unchanged
- Rows: FS-148.

## 5. Tests, invariants, exit criteria and the ledger

**The acceptance tests are FS-127 to FS-149** (§22.8). Each track registers the schedules of the rows it builds on T2
(`sidecartest/fault`, `fault.Register`), binds the invariants it owns (`fault.RegisterInvariant`), and leaves
exhaustive schedules and T3 reruns the review phase does not name to that phase, as the draft rules say. The rows'
gates are §23.6's.

| Row | Gates (§23.6) | Tracks that build and register it |
|---|---|---|
| FS-127 local backend crashes | M2-out; network store M5-out; purge and drop M10-out | T3 backend, T4 memory, T5 engine-local, T6 host, T9 service, T11 conformance (registers it); M5 case T39 socket |
| FS-128 islands | M2-out; app hosts M8-out; ur.io M13a-out | T14 island-genesis (registers it), T7, T9, T12, T13, T33 (server clauses); app hosts T61 |
| FS-129 network store | M5-out (the phone-wake clause M8-out, question storage-plan-phasing) | T44 network-store (registers it), T6, T8, T35, T38, T39, T40, T43; wake T64 |
| FS-130 away from the holder | M5-out; app hosts M8-out | T46 queue (registers it), T45 cache; app hosts T61 |
| FS-131 caps | M2-out | T10 caps (registers it), T5, T6, T12, T26 |
| FS-132 migrations | M2-out; network store M5-out | T19 migrate-engine (registers it), T18, T23, T47; M5 cases T48 moves |
| FS-133 clashes | M2-out; mail M7-out; listeners M13a-out | T21 migrate-clash (registers it), T18, T20, T23, T47 (vault); mail T59; listeners T80 |
| FS-134 keys and admissions | M2-out | T20 migrate-keys |
| FS-135 upgrade | M2-out; network store M5-out; Team M6-out | T19 (registers it), T7, T31, T32 |
| FS-136 downgrade and lapse | M2-out; store indexer M5-out; mail M7-out | T27 grace-evs (gate_m2_out), T19 (device side), T26, T28, T29, T31, T32; mail T59; Team T78 |
| FS-137 deliveries | M7-out; sends and deposits M9-out | T58 mail-receiver (registers it); sends T76 |
| FS-138 export and import | M2-out; network store M5-out | T22 export-import (registers it), T2, T23; lost holder T48 |
| FS-139 gates on Community | M2-out; flows M4-out; sockets M5-out | T15 community-gates (registers it), T16, T33, T52; sockets T36, T42 |
| FS-140 a lying holder | M5-out | T49 headcheck-community |
| FS-141 the bar and wizard | M2-out (CLI); network store M5-out; app hosts M8-out; ur.io M13a-out | T12, T19, T23 (CLI); sync status T46; adapters T61 (the apps' screens are the UI developer's) |
| FS-146 a phone's forwarding on Community | M8-out | T62 storage-sdk-vpn (registers it), T16 |
| FS-147 a phone's island in its OS backup | M8-out | T61 storage-sdk (T2 on a fake backup service); T4 surrogates and the physical phones are §22.9's, open |
| FS-148 pairing | M5-out; mail M7-out; apps M8-out; sends M9-out; listeners M13a-out; attach M14-out | T50 pair-route (registers it), T8, T17, T35, T51, T52; mail T60; apps T61, T63; sends T77; listeners T80; attach with compute's M14 Harness |
| FS-149 the listeners list | M5-out | T37 listeners-list (registers it), T2, T41; T3 in T42 |

**Invariants.** FI-31 local stores: T11 binds the oracle (T3's backend checks feed it). FI-32 away from the holder:
T46 (T45's eviction clause). FI-33 store migration: T19. FI-34 log custody: T7, on api's wrapper from T31. FI-35 cloud
custody: T74 (T65's engine checks feed it). FI-10 and FI-28 gain cases in T49 and T20. R-TEST-13 and R-TEST-14 are
the sum of these; CC5 is T2's capture class, used by T22, T61, T71.

**§23.4's exit criteria, and the tracks that meet each** (the design's words, abridged):
- **M2**: "an island passes the same evs suites the hosted store does" (T3, T9, T11); "a migration runs between
  islands and the hosted store each way (islands to hosted at an upgrade, hosted to an island in a downgrade's grace)
  and from an export restored" (T19, T22, with T26 to T32 at api); "each kind of clash resolved each way" (T21, T47;
  mail at M7); "a cap refuses payload while maintenance passes" (T10); "an export imports whole" (T22); "gates pass a
  Community network's traffic on its two ends' membership alone" (T15, T33); §20.7's graces and §19.4's grace pass
  (T26 to T29); `ur storage` (T12, T23); IndexerSet.store and bits 4 and 5 reserved (T8; T1 and design-merge-814
  declare them).
- **M4**: FS-139's flows case (T15); §17 on Community at the derived block and addresses (T17).
- **M5**: "a network store passes over evs/store the evs suites an island and the hosted store pass" (T39 running T11's
  suites over the socket); "a migration runs into and out of it (an island into it, a store move, a store indexer's
  removal, hosted to it in a downgrade's grace, it to hosted at an upgrade), each kind of clash resolved each way"
  (T48); "the write queue delivers once its holder returns" (T46); "the listeners list answers only the network's own
  clients, from live registrations alone and blinded names by the token path" (T37, T42); "a device finds the network
  store's holder by its network mark and joins it only once the store's Genesis matches its store_genesis and after the
  safety-number check" (T44); "two islands pair from the CLI ... a mismatch cancelling both, reach each other's services
  and bridge entries ... unpair in one act ... retire their pairings at a store indexer's designation" (T50, T51, T48);
  D-PROTO-26's HeadCheck rule (T49); S14 (T46).
- **M7**: "a Community network's mail reaches its store indexer, or its one receiver device, and waits on its senders'
  retries while none is online"; "a device refuses to listen on smtp/25/mx while the list shows another ..., the
  receiver moving only with the mail repos' migration" (T58); "a daemon paired with the receiver reads its mail live and
  sends same-network mail through it" (T60); "a lapsed network's mail still lands in its hosted mail repos through its
  grace, a chosen downgrade's waiting" (T27, T59).
- **M8**: "the bar, wizard, storage settings and sync status pass §22 in the desktop, iOS and Android apps" (T61's
  surfaces; the screens are the UI developer's, so this criterion closes only with their builds); "two devices pair from
  the apps' pairing screens" (T61; screens theirs); "a device paired with the mail receiver reads its mail live ... and
  makes burners through it, and an unpaired one says mail is on the receiver" (T63); FS-146 (T62), FS-147 (T61).
- **M9**: "a deposit to a Community network with no receiver online waits in its sender's outbox and lands once one is"
  (T76); "a device paired with a Community network's receiver sends internet mail through it, a paired desktop proving
  its own send where the receiver is a phone" (T77; the phone clause waits on D-MAIL-22, section 9).

**Ledger entries the orchestrator adds when it cuts these tasks** (question storage-plan-task-ids). Each names the
track that drafts it; the plan JSONs are the orchestrator's to edit.
- **EVS1-M5-01** (the owner's, S14's owner in scenario.go): "The network store's write path away from its holder: the
  cache and write queue, and S14". Milestone M5, repos sidecar, spec R-EVS-28, R-EVS-29, D-EVS-76, D-SDK-37, FS-130,
  FI-32, S14; needs storage-cache's cache and storage-socket's `evs/store`; provides `EvsWriteResult.Queued`,
  `QueueStatus`, the quiet sync status and S14's run; track storage-queue (T46).
- **EVS1-M2-51** "The local backend's conformance: the hosted suites on the local backend, FS-127 and FI-31's oracle";
  M2; spec D-EVS-72, D-TEST-19, FS-127, FI-31; track storage-conformance (T11).
- **EVS1-M2-52** "The migration engine between an island and the hosted store, and FI-33's oracle"; M2; spec D-EVS-77,
  D-EVS-80, R-EVS-30, FS-132, FS-135, FS-136, FI-33; track storage-migrate-engine (T19).
- **TEAM-M2-22** "One authorization-log sequencer for api and every Community holder, and FI-34's oracle"; M2; spec
  D-TEAM-34, D-TEAM-36, D-TEAM-39, FS-135, FS-136, FI-34; track storage-log-sequencer (T7).
- These are the catalog's oracles for FI-31 to FI-35. If design-merge-814 wrote other oracle ids or placeholders,
  storage-fault-catalog (T82) sets these.

## 6. The sdk surfaces the apps need, and what is the UI developer's

The apps' screens are the UI developer's (QD-1481); this plan builds only the sdk surfaces they bind, each in
`Team()`'s shape (made once per Sidecar, `State()` as JSON, `Refresh()`, `AddListener` on a Go thread, acts answering
`{ok}` or `{ok: false, code, message}`, sent confirmed in remote mode):
- **`Storage()`** (T61): `Status` (§5.4's `SidecarStorageState`: mode, holder, store, cap, cache and queued bytes, the
  holder's reachability, pending migration bytes, the grace), `SetCap`, `SetCacheCap`, `SetStoreIndexer`, `Export`,
  `Import`, `SetFolders`, `SetBackup`; `Migrations()` (`List`, `Start`, `Resolve`, `Pause`, `Resume`); `Pairings()`
  (`Candidates`, `Open`, `Start`, `Confirm`, `Unpair`, `List`). They serve ST1 to ST18 and the desktop menu's D1 and D2.
- **`SidecarEvs`'s offline answers** (T61 over T45 and T46): `EVS_HOLDER_OFFLINE` naming the holder, `queued` writes.
- **`SidecarMail`'s remote mail and `GetMailPlace`** (T63): "Mail is on <receiver>" with Pair and Set up a store
  indexer.
- **`CloudSetup()`** (T73) for CL1 to CL10, with CL10's and §11.11's additions named in that track.
- **What the UI developer builds, not here**: the migration bar in every app, the wizard's screens (ST7 to ST16), the
  storage settings and its sentences ("Your data lives on your devices, and in your phone's encrypted backup with Apple
  or Google if backup is on"), the pairing screen (ST18) and its number display, the mail-on-receiver states, the cloud
  wizard's screens CL1 to CL10, the desktop menu D1 to D3, ur.io's storage pages (with M13a's page Worker), and the
  apps' native backup flags (iOS's backup exclusion and Android's backup rules), which the sdk's
  `SidecarStorageBackupHost` seam drives (question storage-plan-phone-backup-seam).

## 7. Questions and readings

**Questions** (`.stack/questions/storage-plan-<slug>.md`, recommendation first; every track builds on the
recommendation unless RESOLUTIONS.md records another answer).

| Slug | Asks | Recommendation | Tracks a different answer moves |
|---|---|---|---|
| decision-numbers | Which side keeps owner decision numbers 814 to 817 in design-merge-814 | The owner's; the build's eighteenth fold becomes 818 to 823 | design-merge-814, every citation |
| indexerset-field-numbers | ENC-M14-03's IndexerSet.enclave_id against the fenced store = 6 | enclave_id takes 7 (and IndexerRow's 8) | enc-m14-01, T1, T8 |
| task-ids | Ledger ids for FI-31 to FI-35's oracles and EVS1-M5-01's entry | Mint EVS1-M2-51, EVS1-M2-52, TEAM-M2-22, ENC-M8-01; take EVS1-M5-01 | T7, T11, T19, T46, T74, T82 |
| wire-numbers | The plan's wire numbers and names (section 3) | Take them | T1, T35, T37, T39, T50, T71, T80 |
| metadata-rows | §2.8 rows the tracks need before design-records folds them | metadataListAdditions naming this question | T1, T18, T26, T37, T53 |
| manifest-shape | EvsStoreManifest's format 1 for a store of any size | A signed body over the SHA-256 of a streamed, sorted object list | T1, T22 |
| store-layout-files | The lock, temp and push-sequence files and a failed directory sync | Top-level `lock`, `.tmp/`, `sequence`; poison the store on a failed dirsync | T3, T4, T9 |
| cap-status-code | 429 RESOURCE_EXHAUSTED or 403 QUOTA_LIMIT at a local cap | 403 QUOTA_LIMIT with limit_key store_cap or store_disk | T6, T10 |
| holder-clock | What clock check a holder answers where the OS exposes none | Request path sure; deleting jobs judged by the OS or a monotonic-step check | T6, T9 |
| paired-row-reason | How rows-only readers know a revocation was `unpaired` | `SidecarRow.revoke_reason = 24` and unpaired ranked below lost and removed | T7, T8, T50 |
| same-id-readmission | How a bit-5 admission becomes a full one at a join, and back | Same identity key replaces in place, rewriting capabilities | T8, T44, T48 |
| upgrade-before-adoption | Rules for a paid network before its first migration adopts | Community's rules while api holds no entry 0 and Community-enrolled sidecars exist | T32, T33 |
| gates-in-grace | How gates learn a network in a grace is Community | Heads filtered by grace_kind, plus api's local_store marker | T15, T33 |
| renewal-handback | How api learns a holder continued the log, and who may adopt | api reopens only on an adopt call; the uploader rule of a site loss | T19, T32 |
| remove-client-signed | What a signed remove-client takes | A SidecarRevoke, a MemberRevoke, or one inside an AuthorityProposal | T16, T33 |
| pair-tagged-client | How a holder refuses a client api lists as tagged | `tagged` on `GET /sidecar/identity?client_id=` | T50, T33 |
| unpair-in-turn | The peer's automatic SidecarRevoke against §5.8's mode rule | Refuse the peer locally at once; file at the person's answer | T50 |
| tls-grant-expiry | Where Community's tls/ time box reads "the expiry the registration states" | A `grant_expire_millis` registration field with a sock-1 row | T53 |
| sidecar-hint-route | `POST /sidecar/hint`'s topic form and caller | The 36-character UUID topic subscribers use; any sidecar client | T64 |
| phasing | The design's milestone mismatches for paired mail, MCP, the listeners session and FS-129's wake | Follow §23.4 and §23.6; gate FS-129's wake at M8-out | T52, T58, T60, T64, T80, T82 |
| migration-driver | How a driver drives a move another device makes, and with whose rights | A store route the mover answers; the mover moves what it holds admin on | T48 |
| migration-object-list | What the list route lists for a verify across stores | Logical keys hashed as served | T18, T19 |
| gkm-migrate-route | How a whole move carries gkm objects byte for byte | `POST /gkm/repos/<id>/migrate`, create-once while arriving | T18, T19 |
| moved-tombstones | A moved tombstone meeting a move back up, and CC3 after a grace | Turn it back to arriving by If-Match; CC3 exempts tombstones | T18, T29 |
| queued-revoke-expiry | A queued SidecarRevoke past its not_after | Re-sign the same body under the original confirmation | T46 |
| skipped-repos | Whether a skipped repo stays usable after the rest moves | It stays readable and writable at its source until deleted there | T19, T48 |
| merge-unverified-statements | A merged repo's statements by signers the destination does not admit | Migration mode takes them unjudged; activation needs EvsMoved | T18, T20 |
| phone-backup-seam | How the sdk applies the OS-backup switch | A host seam `SidecarStorageBackupHost.ApplyBackup` | T61 |
| vpn-community-handoff | What D-SDK-35's hand-off carries | Also gkm objects and paired peers' reach answers | T62 |
| grace-detection | How soon a downgrade turns the hosted store read-only, and the kind's first day | A 60 s detector; the end written at once as a lapse's, the kind set once | T26, T28 |
| grace-deposit-uploads | How evs classes a deposit's segment upload in a lapse's grace | Pass uploads into mail repos within the room; refuse the push | T27 |
| wizard-hosted-room | Where the wizard reads the hosted room | QuotaLimits gains the hosted stored_byte_count | T19, T26 |
| spent-direct-path | A spent Community device reaching its holder on a direct path | Find answers a holder ticket on a direct-only path; relays stay refused | T38, T39 |
| remote-mail-subject | Which subject the receiver judges a remote mail call as | The member's-device view for the mail service alone | T60 |
| mail-merge-label | How a merged message is labeled | Its source IndexEntry carried, marked merged | T59 |
| mcp-queued-base | How an MCP write names a queued change as its base | An additive `base_queue_id` | T52 |
| compute-budget-raise | Budget raises (kind 21) on Community | Refused there; the devices' compute block binds | T79 |
| record-stream-check | D-MCP-40's "each frame's tag" against RECORD.md's one-shot seal, and v2 bodies | Stream the one-shot open to a Blob, release after the tag; v2 whole within the cap | T25 |
| receiver-rows | api rows that name a Community receiver (mail_host_key, {mxr_}) | Keep them (they are the edge's routing state); amend the "no row" text | T58 |

**Readings that need no question** (each closed and changing no D- item, format or invariant):
- The listeners list pages by HSCAN, sorted within a page, with an opaque cursor, as GET /socket/list pages (T37).
- The hints stream's frames are told apart by order: PushReset parts until complete, then PushHints; a holder that must
  reset closes the stream (T40). No wire change.
- An unpaired device names the receiver by resolving its client id through the app's own api session, the CLI falling
  back to a short sidecar id (T60, T63).
- Community's tls/ endpoint count refuses a new (host, port) once the other live names reach the limit and always passes
  renewals; two first registrations at once may both get in (T53).
- The holder's runtime: tasks in memory, every chain restarted at open and one-off runs re-derived; receipt keys drawn
  in memory monthly with a 48 h overlap (a restart re-uploads pending uploads); QuotaLimits unknown until the first
  answer means not enforced (§20.5's flag governs); the format-2 instance, purge and drop modes are settings, observe
  until the owner turns them on (T5, T6).
- An export's snapshot is a service lease holding GC, purge, drop and shred deletions with a frozen listing (T22).
- A migration's `migrate/` record lives in the mover's held store, else its sealed state, when the source is hosted or
  an export (T19). An aborted move's arriving copy is kept for a resume; the person's cancel files RepoDelete for it.
- A same-id repo whose source is a prefix of the destination moves nothing and is no clash (T21).
- A lost holder's recovery shows on the status route as reseed with its incident id, and a store-wide hint (T48).
- `storage.state` lives at `net/<n>/storage/storage.state`, since a component may not take a file class's name (T12).
- Limits the design states without a field become settings: the pairing window (5 min), ended pairings kept (7 days),
  the queue event's interval (1 s), the listing interval (10 min), unpair retries, `HolderRetryMaxInterval` (10 min)
  beside `HolderRetryInterval` (30 s) (T9, T12, T50).
- The pairing number lives in an untagged identity file, so its vector runs on every leg (T50).
- `Storage()` carries both §18.5's calls and Team()'s view-controller shape; `Pairings().Open` is an explicit act;
  `storage.designate {subject, enclave}` is a Confirm method for a remote app's `SetStoreIndexer` (T44, T61).
- Long jobs (export, migrate) start and answer at once, with progress as storage events (T23).
- The pairing route's bodies and remote mail's are JSON between devices, end to end encrypted, with no proto, fence or
  §2.8 row (T50, T60).
- Standing approved-recipient records do not cross a pairing: every non-member send from a paired device asks (T60).
- The cloud wizard's progress in remote mode is polled through `cloud.status`; Share on islands answers
  `CLOUD_SIGN_IN`; Google's OAuth client ids are settings per platform (T65, T69, T73).
- Restricted sessions are Community's alone; edge callers may not list listeners; an `evs/store` registration's
  protocol is `evs-store` version 1 (T35, T37, T38).
- A gate learns a network is local from api's marker and the tier both (T15).
- DNS in a grace stays grant-driven from the frozen projection; the deletion waits while `reseed` or `restore_hold` is
  on; repos still moving or arriving at the grace's end wait for their migration's outcome; a hosted Community network
  from preview builds takes a lapse's grace with a mail room of 0; a cluster's deletion slot frees once its repos are
  shredded or held; sock-1 productions are Community's alone (T28, T29, T34, T54).
- `IndexerSet.store`'s verdicts hold on every tier, "ignored on Pro and Team" meaning honoring only; a store-only
  designation is valid with no services (T8).
- A holder runs api's row checks through `GET /sidecar/identity?client_id=`; an ephemeral reap on a local network
  revokes the identity (T33).
- §5.9's auto-lock never applies under the busy rule: a store indexer takes `SidecarInstance.Hold()` (T12);
  `RetireIndexer` and `uninstall-daemon` refuse a store designation (T23).
- D-MCP-36's offline and queued answers have no FS row: their tests are §22.5's §16 row (T52).

## 8. What a design-records fold owes

Built meanwhile under the questions named, through `testFenceAdditions`, `testUnfencedFence` or
`metadataListAdditions`. Grouped by section; each is a gap, an under-specified point or a contradiction the surveys
found.
- **§2.8**: evs-1's repo states (arriving, moving, moved), migration_id and the destination mode; api-13's grace kind and
  end; sock-1's store_genesis, a Find's holder and (if taken) the grant expiry; sock-2's listeners arguments; api-7's
  revoke reason (if taken); sock-1's "why" naming productions (metadata-rows).
- **§4**: the `storage_` files' `!sidecar_page` tag until M13a and `StorageEngines`' twin type where ServiceHost does not
  exist; D-REPO-10's backend list omits that the engines require Budget, Metrics and ClockCheck; the pairing number's
  file builds on every leg (§22.5), not in `storage_pair.go`.
- **§5**: §5.8 defines no `cloud.*` methods though §4.5 and §18.5 cite them; `storage.state`'s path against the
  component's name; `HolderRetryInterval` holds two values; the settings fields listed in section 7's readings.
- **§6**: §9.9 frames PushReset and PushHint alike (the readings' order rule); D-PROTO-24's "32 lowercase hex" topic
  against the code's UUID form (sidecar-hint-route).
- **§7**: §7.8's auth-key row puts the `#bundle` on pre-approved keys only, while the cloud invite carries one; the
  unpaired reason's place in the repeat rule; same-id replacements; the hand-back mark (paired-row-reason,
  same-id-readmission, renewal-handback); D-ACL-26's claim that gates already have the no-config path (only the contract,
  peers and share gates do); D-TEAM-34's reaps rely on an identity status that only log-effect removals set.
- **§11**: the layout's `lock`, `.tmp/`, `sequence` (store-layout-files); §5.9's `store/` row lists fewer families than
  §11.13.1; the cap's status code (cap-status-code); EvsStoreManifest's size (manifest-shape); the verify row's "by
  signature" against the boundary's vouching (merge-unverified-statements); §11.11's journal is desktop-only today, the
  queue every leg's; the list route's keys (migration-object-list); gkm's recovery-wraps route takes active repos only;
  hosted evs runs no Tasks, so a holder will queue epoch copies and shreds hosted evs does not.
- **§13**: D-TLS-16's "expiry the registration states" names no field (tls-grant-expiry).
- **§15**: "no row naming the receiver" against mail_host_key.receiver_sidecar_id and {mxr_} (receiver-rows); D-MCP-40's
  per-frame tag against the one-shot seal (record-stream-check).
- **§17**: BridgeAddressBody carries no derivation index, which readers recover by trying 0 to 7.
- **§18**: D-SDK-35's hand-off omits gkm objects and reach answers (vpn-community-handoff); CloudSetup() lacks CL10's and
  §11.11's pieces (named in T73).
- **§20**: D-QUOTA-19's "Team's storage_overage_max" is the Team limit only while the overage is priced, 200 GiB today;
  §20.6's spent device on a direct path against §9.6's Find (spent-direct-path); the grace's start against an hourly pass
  (grace-detection).
- **§22 and §23**: FS-129's wake clause gated at M5-out while the route lands at M8; FS-137's deposits at M9 against
  §15.17's same-network delivery at M7; STORAGE-HANDOFF's paired-mail and MCP milestones against §23.4, §15.17 and
  §16.18; D-ACL-28's session at M13a against STORAGE-HANDOFF §5.2 (phasing); CC3 against kept tombstones
  (moved-tombstones).
- **DESIGN-COMPUTE.md**: D-ENC-20's "every cloud enclave" disk against D-ENC-19's indexer-only store; the broker seeing a
  chip id through collateral (cloud-collateral-egress); kind 19's region (cloud-card-region); labels on service accounts
  and pools, which GCP may not take (to verify at M8's entry); the AWS account-number fallback's alias ARNs (to
  verify); ENC.md's "persistent volumes Later" superseded by 817.

## 9. The owner's open proposals, and how the plan routes around each

**Decided 2026-12-02** (the owner's answers QD-1680 to QD-1684; section 0's point 6): every item below is now answered and built as its track's note says; the text below is kept as the plan read them before.

None is decided here. Each has a seam that either answer fills, and an interim behavior in the closed direction.
- **D-QUOTA-18, what counts as a chosen downgrade.** T28 reads each market's end reason once
  (`ReadNetworkFallEndReason`) and maps it through `DowngradeGraceSettings.ChosenEndReasons`, empty until the owner
  answers: every fall is a lapse meanwhile, the 90-day grace that keeps mail and deletes nothing sooner. The proposal's
  answer is the one line {customer_cancel}.
- **D-BRIDGE-30, no address-block choice on Community.** T17 builds D-BRIDGE-29's derived addresses (decided) behind
  `bridgeAddressPolicy`: the community policy derives addresses within whatever block the store records and derives the
  block only where none is recorded. The narrowing "no block chosen on Community" (refusing `ur bridge block` there) and
  a signed Community marker for the ledger's derivation rule are the switch the answer turns; meanwhile the ledger
  checks derivations only on cross-island inputs.
- **D-TEAM-42, removing a store indexer down to one device.** T48 builds the removal move; the clause re-admitting the
  other devices with bit 5 in place of their full admissions, and the rotation that follows, sit behind
  `Sidecar.FilePairedAdmission`, which nothing calls: until the owner answers, the other devices end as unpaired
  islands that may pair again by the ordinary route. Pairing's other mechanics (T50) follow D-TEAM-41, decided, and the
  design's text, since FS-148 gates M5 on them.
- **D-MAIL-22, a paired desktop proving its own sends when the receiver is a phone.** T77 builds both routes behind
  `mailRemoteSendModeFor`, which answers `receiver_outbox` until the owner answers: a phone receiver's paired sends wait
  queued for a prover host, listed as incomplete. The rest of D-MAIL-22 (remote mail itself) rides D-MAIL-19, decided.
- **No wake for a closed paired app** (Later: `mail-paired-wakes`). T60 builds no wake; the paired device polls every
  30 s while its mail view is open and at foreground, and a later wake would add a push beside it.

## 10. Follow-ups, risks and the owner's steps

**The known follow-ups.**
1. **The fault catalog's rows**: design-merge-814's brief takes them; T82 runs only if its report leaves any (or names
   placeholder oracles), with section 5's ids.
2. **Readers open record bodies whole**: T25 builds the streaming check of version-3 agent signatures on read, after the
   Blobs commit and safe-m13-10.
3. **EVS1-M5-01's ledger entry**: section 5 gives its text and four companions; the orchestrator adds them when it cuts
   these tasks (question storage-plan-task-ids).

**Risks.**
- **Size.** 82 tracks over M2, M5, M7, M8 and M9. The M2 foundation (T1 to T24) gates everything; T3 to T7 run in
  parallel after design-merge-814, and the server tracks (T26 to T34) wait on main-merge-server.
- **The Blobs commit's timing** decides when the working-set tests of T19, T22, T24, T25, T45, T46 and T60 can pass;
  until it lands they are written and listed incomplete, never weakened.
- **Hot files.** wire_lock.json, design_unfenced_test.go, settings_storage.go, gate_m2_out.go, gate_m5.go,
  barriers.txt, bringyour.yml and server's route tables and migrations file are treated as shared lists; everything
  else is disjoint unless ordered, and the after lists name every in-flight holder found in busy files on 2026-12-01.
  Tracks placed later should re-check against the then-current queue.
- **The engines' memory on app hosts.** evsservice reads 2 MiB push bodies and caches up to 16 MiB of log pages; on a
  phone's island that sits outside §11.15's 4 MiB unless the engine's request bodies take Blobs. T61 lists it, and a
  review-phase track brings the engine under Blobs and app presets (D9 of the service survey).
- **A partial Community.** Until T39 (M5), a Community network has islands only; until T26 to T33 land on server,
  upgrades and graces run against FakeApi in tests only. No release should enable Community storage for real networks
  before M2's server half lands.

**The owner's steps** (the build deploys nothing):
1. Answer section 0's two numbering questions before design-merge-814 runs, and decide the five proposals of section 9
   when convenient.
2. §22.9 physical runs require an iPhone and an Android phone to test the OS backup path (FS-147).

## 11. Not covered

- The apps' screens, ur.io's pages and the desktop menu (the UI developer's; section 6).
- Browser islands in the origin private file system and the page Worker's `evs/store` dial (M13a, D-SDK-36, D-SOCK-18);
  a browser island's pairing (Later).
- Scheduled local backups, a gate on Community's receiver row, and sealed report copies for Community (DESIGN-DEFER.md).
- Bittensor providers' persistent volumes (DESIGN-COMPUTE's EPC-10 and the written asks before M11).
- The review phase's exhaustive FS schedules, T3 reruns beyond those named, mutation sweeps and soaks.
- The dependency upgrade on main (deps/upgrade-2026-12-01), which lands with connect's and touches no storage track.

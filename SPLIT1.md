# SPLIT1 — Storage islands and signature migration

Prepared 2026-12-05T17:11:10-06:00. This handoff transfers **110 unfinished implementation tracks** to the receiving developer, comprising **66 Storage and 44 Signatures**. Keep both families together. Storage import/export and paired routes depend on signature work, and the two families share wire, identity and fault-test surfaces.

The sending workspace retains its current ten implementation slots. None is in this split. The overall cohort remains **59 complete of 291** at handoff. Of the **232 unfinished** tracks, **110** transfer and **122** remain local. Count transferred work as complete only when its landing evidence is verified.

## Start here

- Download the pinned repository bundles with Git LFS and verify the exact ledger using the [transfer instructions](handoff/split1/README.md).

- Start with [HANDOFF](HANDOFF.md), [Storage handoff](STORAGE-HANDOFF.md), and [Signatures handoff](SIGNATURES-HANDOFF.md). Use the current Sidecar design for later corrections, including owner decision 822. The separate scheduler packet contains the detailed build plans and owner resolutions.
- The separate ownership ledger, [`state/split1-tracks.json`](handoff/split1/state/split1-tracks.json), contains the exact original scheduler briefs, files, task IDs, branch observations and prior holds. A listed local ref or commit may require a bundle or approved transfer before it is reachable from another checkout. The complete track inventory is below.
- Before editing, sync or import the approved starting refs into private track worktrees. Inspect existing drafts and test receipts, then agree on shared-file order with the local developer. Report exact base and final commit/tree, test commands and raw first/terminal output, process drain, unresolved dependencies, and any source rework at handback.
- Work on each repository’s `sidecar` line using isolated `sc/<track>` branches. Follow the normal repository and integrated gates. Keep production enrollment, real credentials, release-key ceremonies and deployment with their authorized owners. Connect pushes need separate owner approval.

## First sequencing decisions

- Preserve the original per-track prerequisites shown below. The inventory includes blocked work so the recipient owns each family end to end. A transfer does not satisfy a prerequisite.
- Signatures starts at `sig-measure` after its design base, using the required physical iOS and Windows browser evidence. Hold dependent `sig-key` and release steps where the brief requires that evidence. Preserve the statement/token algorithms as specified. For releases use owner decision 822’s offline RSA-4096 and ML-DSA-87 pair, independent of the ML-DSA-65 statement/token contracts.
- Storage starts from the landed storage foundations and design pin. The sequencer’s prior authority hold remains in force. Read the transferred prior waiting rows before planning the next ready wave. Work through verified logs and store state before dependent migration, bridge, Community, and consumer work.
- Coordinate cross-owner predecessors in the table. In particular, local SAFE can intersect record work, Mail and Calendar can intersect mailbox consumers, Connections can intersect shared policy paths, and program and browser ownership remains with its current tracks. This handoff grants no authority to implement predecessor tracks outside the inventory.

## Repository observations

These are local Sidecar refs at handoff. An empty entry means the ref was absent. Remote tracking names are informational and can trail the local implementation. The reviewed full Sidecar replay remains local and independent.

| Repository | Local sidecar commit | Checked-out branch |
|---|---|---|
| `build` | `8503d48563fe4e595e475efe58b0dec464f8b39c` | `sidecar` |
| `config` | `102a6707336393ff1bc05658704f9ddba6687c38` | `sidecar` |
| `connect` | `0e5e9d6c95c92bd401dee6dc1af8f2c01084dd6e` | `sidecar` |
| `operator-core` | `6e252ef7c3167db390f30682d03af0116a75c6a5` | `sidecar` |
| `sdk` | `fb3bfeb99de68b00151246fa8786af80ada2338b` | `sidecar` |
| `server` | `3cf51264887ae679969bcbd6613a8864a78221b0` | `sidecar` |
| `sidecar` | `932142ea48f837a1f7f5102784ebe9b3f4e9b72b` | `sidecar` |
| `warp` | `d302d892e5d5b5a1974ff750cf7d6565faf91df2` | `sidecar` |
| `xops` | `ce9a813dbb18ea171b2c551bbaf9c60604434f4a` | `sidecar` |

Ledger SHA-256 `7b1bdcbcc08de7b8cae329729815730353436f2f60386b30e0f2fd3ee4b5131f`.

## Exact transferred inventory

### Storage islands and consumers

| Track | Repositories | Task IDs | Recorded prerequisites |
|---|---|---|---|
| `storage-auth-reserve` | sidecar | — | design-merge-814, enc-m14-01, team-create-in-place, storage-log-sequencer, cacl-m14-01 (enc-m14-01 holds config_admit.go, config_state.go and config_indexer.go; team-create-in-place holds config_authority.go; cacl-m14-01 holds acl_consent.go and config_leaves.go) |
| `storage-bridge-derive` | sidecar | — | storage-island-genesis, storage-current-store |
| `storage-bridge-paired` | sidecar | — | storage-pair-route, storage-bridge-derive |
| `storage-cache` | sidecar | — | storage-current-remote, storage-caps, storage-migrate-keys |
| `storage-caps` | sidecar | — | storage-service |
| `storage-community-abuse` | server | — | main-merge-server, design-merge-814, storage-community-api |
| `storage-community-api` | server connect | — | storage-log-adopt-server, storage-grace-pass, storage-grace-delete |
| `storage-community-edge-login` | server | — | storage-community-api, tls-signin-issuer, tls-signin-charge-api, prog-m13-18 |
| `storage-community-gates` | sidecar | — | storage-log-sequencer, cacl-m14-01 (cacl-m14-01 holds acl_eval.go) |
| `storage-community-names` | server | — | storage-community-abuse, prog-m13-18, tls-signin-issuer, storage-community-tls (prog-m13-18 and tls-signin-issuer hold the abuse scan and published-names files) |
| `storage-community-tls` | sidecar server | — | storage-sockets-gate, storage-socket-service, storage-socket, storage-sockets-server, prog-m13-17 (and the answer to storage-plan-tls-grant-expiry, which needs a sock-1 row through design/source) |
| `storage-compute-agents` | sidecar | — | storage-migrate-clash, skill-m13-02, harn-m14-03 (skill-m13-02 holds agents_find.go) |
| `storage-compute-broker` | sidecar server | — | bal-overrun-charge-network, storage-community-gates, storage-community-api, main-merge-server, outbound-answer-links, tls-signin-charge-api (bal-overrun-charge-network changes broker_authorize.go and controller/compute_ledger.go first; the last two hold route_authz.go) |
| `storage-compute-history` | sidecar | — | storage-queue, storage-daemon-core, prog-m13-03 (prog-m13-03 holds session_continue.go) |
| `storage-compute-programs` | sidecar sdk | — | prog-m13-01, prog-m13-11, prog-m13-15, prog-m13-16, prog-m14-01, storage-queue |
| `storage-conformance` | sidecar | EVS1-M2-51 | storage-service, storage-caps |
| `storage-current-remote` | sidecar | — | storage-current-store, storage-socket, storage-listeners-list, storage-socket-hints |
| `storage-current-store` | sidecar | — | storage-daemon-core, storage-log-sequencer |
| `storage-daemon-core` | sidecar | — | storage-service |
| `storage-daemon-migrate` | sidecar | — | storage-daemon-core, storage-migrate-clash, storage-export-import |
| `storage-export-import` | sidecar | — | storage-wire, storage-migrate-routes, storage-migrate-engine, storage-harness (and the owner's Blobs commit), sig-key |
| `storage-grace-delete` | server sidecar | — | storage-grace-pass |
| `storage-grace-evs` | sidecar | — | storage-tiers-server, design-merge-814, storage-migrate-routes |
| `storage-grace-monitor` | server | — | storage-grace-pass, gamma-m12-12 (gamma-m12-12 holds alert_classes.go and SIGNALS.md) |
| `storage-grace-pass` | server config | — | storage-tiers-server, main-merge-server, design-merge-814 |
| `storage-grace-team` | server sidecar | — | storage-grace-delete, storage-grace-pass |
| `storage-headcheck-community` | sidecar | — | storage-restricted-session, storage-auth-reserve, storage-socket, storage-current-remote |
| `storage-hints-wake` | sidecar server connect | — | storage-socket-hints, main-merge-server, outbound-answer-links, tls-signin-charge-api (the last two hold api.go, route_authz.go and connect/api/bringyour.yml) |
| `storage-island-genesis` | sidecar | — | storage-current-store |
| `storage-listeners-community` | sidecar sdk | — | storage-restricted-session, lstn-m13-12, lstn-m13-14, storage-pair-route, storage-bridge-paired (and design_unfenced_test.go's holders (a shared list here)) |
| `storage-listeners-list` | sidecar connect | — | storage-wire, storage-sockets-gate, outbound-answer-links, tls-signin-charge-api (the last two hold connect/api/bringyour.yml) |
| `storage-listeners-warp` | warp | — | storage-listeners-list, tls-signin-tlsedge-host (tls-signin-tlsedge-host holds warp/services/sidecar_blocks_test.go) |
| `storage-log-adopt-server` | server connect | — | storage-log-server, storage-tiers-server, outbound-answer-links, tls-signin-charge-api (the last two hold server/api/api.go, route_authz.go and connect/api/bringyour.yml) |
| `storage-log-sequencer` | sidecar | TEAM-M2-22 | design-merge-814 |
| `storage-log-server` | server | — | main-merge-server, storage-log-sequencer |
| `storage-mail-merge-grace` | sidecar | — | storage-mail-receiver, storage-migrate-clash, mail-archive-label, storage-grace-evs (mail-archive-label holds mail_view.go and MAIL-FORMAT.md) |
| `storage-mail-outbox` | sidecar | — | storage-mail-remote, storage-queue, storage-mail-merge-grace |
| `storage-mail-paired-wake` | sidecar server sdk | — | storage-mail-remote, storage-hints-wake, storage-mail-remote-apps, main-merge-server (storage-hints-wake builds POST /sidecar/hint, which this track extends; storage-mail-remote-apps holds the apps' mail files) |
| `storage-mail-receiver` | sidecar | — | storage-socket, storage-listeners-list, storage-queue, storage-migrate-clash, storage-mcp-community (storage-mcp-community changes sidecar_types.go first; this track avoids mail_component.go, which enc-m14-24 holds) |
| `storage-mail-remote` | sidecar | — | storage-mail-receiver, storage-pair-route, storage-socket, storage-mcp-community, storage-mail-merge-grace (and the owner's Blobs commit) |
| `storage-mail-remote-apps` | sidecar sdk | — | storage-mail-remote, sdk-mail-read, mailcal-m13-10, mail-archive-label, storage-sdk (the first three hold sdk/sidecar_mail.go and the mail view; storage-sdk changes the sdk's shared files first) |
| `storage-mail-remote-send` | sidecar | — | storage-mail-outbox, storage-mail-remote-apps |
| `storage-mcp-community` | sidecar | — | storage-queue, storage-pair-route, storage-daemon-core |
| `storage-memory-probes` | sidecar | — | storage-service, storage-current-store, storage-harness (and the owner's Blobs commit (owner decisions 814 and 815), whose streaming segment PUTs and reads these probes need) |
| `storage-migrate-clash` | sidecar | — | storage-migrate-keys |
| `storage-migrate-engine` | sidecar | EVS1-M2-52 | storage-current-store, storage-migrate-routes, storage-island-genesis, storage-log-sequencer (and the owner's Blobs commit, whose streaming segment PUTs the copy needs) |
| `storage-migrate-keys` | sidecar | — | storage-migrate-engine, cacl-m14-01 (cacl-m14-01 holds gkm_reform.go and gkm_members.go) |
| `storage-migrate-routes` | sidecar connect | — | storage-wire, storage-engine-local, cacl-m14-01, outbound-answer-links, tls-signin-charge-api (the last two hold connect/api/bringyour.yml; storage-engine-local changes evsservice/engine.go, quota_gate.go and settings.go first) |
| `storage-moves` | sidecar | — | storage-queue, storage-network-store, storage-export-import, storage-daemon-migrate |
| `storage-network-store` | sidecar | — | storage-current-remote, storage-auth-reserve, storage-daemon-core, enc-m14-24 (enc-m14-24 holds cli/cmd_indexer.go) |
| `storage-pair-route` | sidecar | — | storage-daemon-core, storage-bridge-derive, storage-auth-reserve, storage-socket, storage-listeners-list, storage-restricted-session, storage-revoke-at-api (storage-revoke-at-api changes identity_act.go first), sig-links |
| `storage-queue` | sidecar | EVS1-M5-01 | storage-cache, storage-migrate-clash, storage-revoke-at-api |
| `storage-record-community` | sidecar | — | storage-migrate-clash, storage-queue, storage-record-v3-read (and the owner's Blobs commit) |
| `storage-record-v3-read` | sidecar | — | safe-m13-10, design-merge-814 (and the owner's Blobs commit; safe-m13-10 holds record_disclose.go) |
| `storage-restricted-session` | sidecar | — | storage-wire, storage-daemon-core |
| `storage-revoke-at-api` | sidecar | — | storage-island-genesis, storage-community-gates |
| `storage-sdk` | sdk sidecar | — | storage-daemon-migrate, storage-pair-route, storage-queue, storage-network-store, csurf-m14-01, prog-m13-04, tls-signin-sdk (the last three hold sdk/sidecar.go) |
| `storage-sdk-vpn` | sidecar sdk | — | storage-daemon-core, storage-pair-route, storage-bridge-paired, lstn-m13-14, storage-revoke-at-api (lstn-m13-14 holds sdk/device_sidecar_channel.go) |
| `storage-service` | sidecar | — | storage-backend, storage-memory, storage-engine-local, storage-host, storage-log-sequencer, prog-m13-01 (prog-m13-01 holds settings.go) |
| `storage-socket` | sidecar | — | storage-wire, storage-restricted-session, storage-socket-service, storage-service, prog-m13-16 (prog-m13-16 holds socket_listen.go and socket_admission.go; its T2 tests use FakeApi's Community exchange (storage-community-gates), and the T3 run waits for storage-community-api) |
| `storage-socket-hints` | sidecar | — | storage-socket, storage-service |
| `storage-socket-service` | sidecar | — | storage-listeners-list, storage-sockets-gate, prog-m13-17 (prog-m13-17 holds socketsservice/find.go) |
| `storage-sockets-gate` | sidecar | — | storage-community-gates, storage-wire |
| `storage-sockets-server` | server | — | main-merge-server, storage-sockets-gate, storage-listeners-list, storage-socket-service |
| `storage-tier-rule-island-reruns` | sidecar | — | storage-fault-catalog, storage-log-sequencer, storage-island-genesis |
| `storage-tiers-server` | operator-core server sidecar config connect | — | main-merge-server, design-merge-814, storage-daemon-core, team-create-in-place, tls-signin-issuer, tls-signin-charge-api, outbound-answer-links (the last four hold server/db_migrations_sidecar_pending.go or connect/api/bringyour.yml) |

### Signature, key and wire migration

| Track | Repositories | Task IDs | Recorded prerequisites |
|---|---|---|---|
| `sig-agent-cert` | sidecar | — | sig-switch-identity, sig-session-proof (step 2 of the nine; about 1 days) |
| `sig-connect` | connect | — | sig-key (step 3 of the nine; about 1.5 days) |
| `sig-fs150` | sidecar | — | sig-session-proof, sig-presence, sig-tickets, storage-fault-catalog (step 2 of the nine; about 2 days) |
| `sig-headcheck` | sidecar | — | sig-seam-wire, sig-rows-config (step 2 of the nine; about 0.5 days) |
| `sig-hello-size` | sidecar | — | sig-seam-wire, sig-connect (step 3 of the nine; about 1 days) |
| `sig-kem-clients` | sidecar sdk | — | sig-connect, sig-seam-identity (step 7 of the nine; about 1.5 days) |
| `sig-kem-edges` | server | — | sig-kem-clients, tls-signin-tlsedge-host (step 7 of the nine; about 1 days) |
| `sig-kem-lb` | warp | — | sig-token-lb (step 7 of the nine; about 1 days) |
| `sig-kem-page` | sdk | — | sig-kem-lb, sig-switch-forward (step 7 of the nine; about 1 days) |
| `sig-key` | sidecar | — | sig-measure (step 1 of the nine; about 1 days) |
| `sig-keys-server` | server connect | — | sig-seam-server (step 2 of the nine; about 1 days) |
| `sig-keys-store` | sidecar | — | sig-seam-identity, sig-seam-config, sig-seam-stores, sig-seam-record, sig-seam-wire, sig-seam-bridge (step 2 of the nine; about 1.5 days) |
| `sig-links` | sidecar | — | sig-rows-config, sig-rows-bridge (step 2 of the nine; about 1.5 days) |
| `sig-measure` | sidecar | — | design-merge-821 (step 0 of the nine; about 1.5 days) |
| `sig-old-out` | sidecar | — | sig-switch-identity, sig-session-proof, sig-presence (step 2 of the nine; about 1 days) |
| `sig-p384-certs` | sidecar server | — | sig-measure, sig-seam-wire (step 8 of the nine; about 1.5 days) |
| `sig-p384-dns` | sidecar server | — | sig-measure (step 8 of the nine; about 1 days) |
| `sig-platform-certs` | xops | — | sig-measure (step 7 of the nine; about 0.5 days) |
| `sig-presence` | sidecar sdk | — | sig-switch-identity (step 6 of the nine; about 1.5 days) |
| `sig-record-note` | sidecar | — | sig-switch-identity (step 2 of the nine; about 1.5 days) |
| `sig-release` | build sidecar | — | sig-measure (step 9 of the nine; about 1.5 days) |
| `sig-rows-bridge` | sidecar | — | sig-rows-config (step 2 of the nine; about 2 days) |
| `sig-rows-config` | sidecar server | — | sig-keys-store, sig-keys-server (step 2 of the nine; about 2 days) |
| `sig-seam-bridge` | sidecar | — | sig-key, sig-seam-fakes (step 1 of the nine; about 1.5 days) |
| `sig-seam-config` | sidecar | — | sig-key, sig-seam-fakes, team-create-in-place (step 1 of the nine; about 1.5 days) |
| `sig-seam-fakes` | sidecar | — | sig-key, harness-names-directory (step 1 of the nine; about 1.5 days) |
| `sig-seam-identity` | sidecar | — | sig-key, sig-seam-fakes, harn-m13-02 (step 1 of the nine; about 1.5 days) |
| `sig-seam-record` | sidecar | — | sig-key, sig-seam-fakes, harness-names-directory (step 1 of the nine; about 1.5 days) |
| `sig-seam-sdk` | sdk | — | sig-key (step 1 of the nine; about 1 days) |
| `sig-seam-server` | server | — | sig-key (step 1 of the nine; about 1.5 days) |
| `sig-seam-stores` | sidecar | — | sig-key, sig-seam-fakes, search-withheld-cli-filter (step 1 of the nine; about 1.5 days) |
| `sig-seam-wire` | sidecar | — | sig-key, sig-seam-fakes, bal-overrun-charge-network (step 1 of the nine; about 1.5 days) |
| `sig-session-proof` | sidecar | — | sig-hello-size, sig-switch-identity (step 3 of the nine; about 1.5 days) |
| `sig-sizes` | sidecar | — | sig-switch-identity, storage-engine-local (step 2 of the nine; about 1.5 days) |
| `sig-switch-delegation` | sidecar | — | sig-links, sig-keys-store (step 2 of the nine; about 1 days) |
| `sig-switch-forward` | sidecar sdk | — | sig-links, sig-keys-store, sig-rows-bridge, sig-seam-sdk (step 2 of the nine; about 1.5 days) |
| `sig-switch-identity` | sidecar server sdk | — | sig-switch-share, sig-switch-recovery, sig-switch-delegation, sig-switch-forward, sig-seam-server, sig-seam-sdk (step 2 of the nine; about 3 days) |
| `sig-switch-recovery` | sidecar server | — | sig-links, sig-keys-store (step 2 of the nine; about 1 days) |
| `sig-switch-share` | sidecar | — | sig-links, sig-keys-store (step 2 of the nine; about 1 days) |
| `sig-tickets` | sidecar server | — | sig-seam-wire, sig-session-proof (step 5 of the nine; about 1.5 days) |
| `sig-token-jwt` | server | — | sig-token-verify, team-create-in-place (step 4 of the nine; about 1.5 days) |
| `sig-token-keys` | server | — | sig-measure, tls-signin-charge-api (step 4 of the nine; about 2 days) |
| `sig-token-lb` | warp | — | sig-measure, tls-signin-tlsedge-host (step 4 of the nine; about 0.5 days) |
| `sig-token-verify` | server sidecar | — | sig-token-keys, tls-signin-front-charge (step 4 of the nine; about 1.5 days) |

## Local scheduling boundary

The sending workspace has removed these names from its pending queue and waiting or queued rosters. The four named DAG tasks are held locally under the split marker. Keep the exact names out of future local placement. Keep prerequisite records open until the receiving developer returns verified landing evidence.

Exact file reservations that intersect the active local roster at handoff are listed below. Recheck file and directory ownership before working because both rosters can change.

| Shared path | Receiving tracks | Local active tracks |
|---|---|---|
| `sdk/cgo/exports_gen.go` | storage-sdk | conn-m13-10 |
| `sdk/cgo/gen/gen.go` | storage-sdk | sdk-ui-device-forwarding |
| `sdk/device_sidecar_forward.go` | sig-seam-sdk | sdk-ui-device-forwarding |
| `sdk/device_sidecar_forward_store.go` | sig-seam-sdk | sdk-ui-device-forwarding |
| `sdk/device_sidecar_host.go` | sig-switch-identity | sdk-ui-device-forwarding |
| `sdk/sidecar.go` | storage-sdk | conn-m13-10 |
| `sdk/sidecar_forward_setup.go` | storage-sdk-vpn | sdk-ui-device-forwarding |
| `sidecar/cli/daemon_mail.go` | storage-mail-remote-apps | mailcal-m13-10 |
| `sidecar/evs_http.go` | storage-current-remote, storage-current-store | safe-m13-10 |
| `sidecar/evs_push.go` | storage-queue | safe-m13-10 |
| `sidecar/evs_read.go` | storage-cache, storage-migrate-keys | safe-m13-10 |
| `sidecar/evs_write.go` | storage-queue | safe-m13-10 |
| `sidecar/session_reader.go` | storage-record-v3-read | sdk-ui-sessions |
| `sidecar/session_storage.go` | storage-compute-history | sdk-ui-sessions |

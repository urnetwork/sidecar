# SPLIT1 resolutions

This excerpt records Storage and Signatures planning decisions and related local gate policy. An open question has its own file under `questions/`. Sidecar owner decision 822 is in the tracked `DESIGN.md` and `SIGNATURES-HANDOFF.md`.

## storage-plan-cap-status-code
Class: owner. Ledger: QD-1534. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: 403 QUOTA_LIMIT with limit_key `store_cap` or `store_disk` and upgrade false, the design's text fixed through design-records

## storage-plan-compute-budget-raise
Class: owner. Ledger: QD-1544. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The raise route answers refused on Community, the devices' compute block binding instead

## storage-plan-decision-numbers
Class: owner. Ledger: QD-1545. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: **The owner's 814 to 817 keep their numbers; the build's fold becomes 818 to 823** (814 to 818, then 819, each moved up by four), renumbered in design/source/ (DECISIONS.md, the sections, README.md, asm data and validator ranges), DESIGN-AMENDMENTS.md, DESIGN-COMPUTE-AMENDMENTS.md and metadata_list.yml, and DESIGN.md rebuilt with build.sh, inside design-merge-814 as a design-records act. Why: The owner's numbers are the ones the owner, the handoff and the design use; the build's fold is the build's own record and moves at the cost of one pass the build controls. Let design-merge-814 do it through design/source/ and build.sh, and say so in its brief. This plan (.stack/plan/STORAGE-814.md) cites 814 to 817 in the owner's sense throughout.


Amended 2026-12-02 by the orchestrator: the owner's pushed decisions now run to 820 (818, 819 and 820 are the harness handoff's), so the build's entries move to 821 to 854 (the original 814 to 847, seven up), not 818 to 851. design-merge-814 builds it.
## storage-plan-gates-in-grace
Class: owner. Ledger: QD-1546. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `GetNetworkAclHeads` leaves out networks whose grace kind is set (up to the detector's lag, failing closed), plus api's positive `local_store` marker on the internal route

## storage-plan-gkm-migrate-route
Class: owner. Ledger: QD-1547. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `POST /gkm/repos/<id>/migrate`, one object a call, create-once while the repo is arriving, with the per-sidecar kp, rk and welcome objects re-published by each device's upkeep

## storage-plan-grace-deposit-uploads
Class: owner. Ledger: QD-1548. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Pass segment uploads into mail repos within the lapse's room, refuse a non-deposit push at step 5c, and let GC take orphaned segments

## storage-plan-grace-detection
Class: owner. Ledger: QD-1549. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: A 60-second detector inside the spent pass writes provisional columns (a kind not yet known, the end at NDT + 90 days, read as a lapse); the hourly pass sets the kind once within a day and moves the end to NDT + 30 days if it is chosen (no warning is due before day 23) Why: With D-QUOTA-18 open, every kind reads as a lapse meanwhile (STORAGE-814.md section 9).

## storage-plan-holder-clock
Class: owner. Ledger: QD-1550. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Two views: the request path always sure (one process writes every fence and arrival, so their order holds), while GC, the purge and evacuation read the OS where it can be read (Linux's adjtimex maxerror and STA_UNSYNC) and a monotonic-step check elsewhere, deleting nothing after a step Why: Deletions keep the design's guard and writes keep working where no OS state exists.

## storage-plan-indexerset-field-numbers
Class: owner. Ledger: QD-1551. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: **ENC-M14-03 takes the next free numbers:** `IndexerSet.enclave_id = 7`, and, if it also adds one to the row, `IndexerRow.enclave_id = 8`; store keeps 6 and 7 as fenced. Why: sent to enc-m14-01 now (before ENC-M14-03 edits config.proto): the owner's fenced numbers stand, and the compute plan's proposed one takes the next free field. The storage plan's wire track (storage-wire, .stack/plan/STORAGE-814.md) declares store at 6 and 7 after enc-m14-01 lands, unless design-merge-814 has declared them already.

## storage-plan-mail-merge-label
Class: owner. Ledger: QD-1552. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Carry the source IndexEntry on a merge-only ref and mark the message merged, its labels kept

## storage-plan-manifest-shape
Class: owner. Ledger: QD-1553. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The signed body carries format 1, network_id, the Genesis's SHA-256, the export id, time, the log's tip, the repo list, and the SHA-256 and count of a separately written object list (one line per object: key, size, SHA-256, sorted by key), which the importer streams and hashes Why: It keeps every object's hash under the device's signature and streams in both directions.

## storage-plan-mcp-queued-base
Class: owner. Ledger: QD-1554. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: An additive `base_queue_id` beside `base_version`

## storage-plan-merge-unverified-statements
Class: owner. Ledger: QD-1555. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Migration mode takes such statements unjudged, the hash chain and the rules no right excuses still checked, and activation requires the EvsMoved, so readers see none of it before

## storage-plan-metadata-rows
Class: owner. Ledger: QD-1556. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Each track writes its row text as a metadataListAdditions entry naming this question, as tls-signin-plan-metadata-rows did, and design-records folds them Why: each track giving its texts in its report.

## storage-plan-migration-driver
Class: owner. Ledger: QD-1557. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: A store route the mover's Sidecar answers to an admitted Owner's device, the engine exposing the driver's signed steps, which the driver performs against the destination itself; the mover moves only repos it holds admin on and names the rest with a device that can Why: now; option 3 to the owner if moves of repos the mover cannot admin prove common. At M2 the driver is the mover, so M2 is unaffected.

## storage-plan-migration-object-list
Class: owner. Ledger: QD-1558. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Logical keys in the mirror layout's names (stmt, rec, seg, slot, pmap, reseed), each hashed as served

## storage-plan-moved-tombstones
Class: owner. Ledger: QD-1559. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `PUT ?migration=` turns a moved tombstone back to arriving by If-Match and the whole history copies; CC3's scan exempts shredded and moved tombstones, which hold no content

## storage-plan-pair-tagged-client
Class: owner. Ledger: QD-1560. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `GET /sidecar/identity?client_id=` gains `tagged`, read at the route and failing closed while api is unreachable (pairing is online anyway)

## storage-plan-paired-row-reason
Class: owner. Ledger: QD-1561. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `SidecarRow.revoke_reason = 24`, fenced through design-records with api-7's row before M2's freeze, and `unpaired` ranked below lost and removed and above reaped Why: Until it is answered every verifier refuses the lift (the closed direction).

## storage-plan-phasing
Class: owner. Ledger: QD-1562. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Follow §23.4, §23.6 and each section's phasing (STORAGE-HANDOFF.md says the design wins), and gate FS-129's wake clause at M8-out in the catalog through design-records

## storage-plan-phone-backup-seam
Class: owner. Ledger: QD-1563. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: A host seam `SidecarStorageBackupHost.ApplyBackup(storeRoot, included) int32`, called at each start and change; the app sets iOS's exclusion and mirrors the flag for its BackupAgent

## storage-plan-queued-revoke-expiry
Class: owner. Ledger: QD-1564. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Re-sign the same body under the original confirmation at expiry, keeping it first in the queue

## storage-plan-receiver-rows
Class: owner. Ledger: QD-1565. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Keep them: they are the edges' routing and key state, refreshed from live registrations, not a record of who holds the store; amend the "no row" text to name mail_network

## storage-plan-record-stream-check
Class: owner. Ledger: QD-1566. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Stream the one-shot open into a Blob (Poly1305 over the ciphertext, SHA-256 for the commitment), releasing plaintext only after the tag; read a version-2 body whole within the blob cap as a named exception, no v2 entry being deployed

## storage-plan-remote-mail-subject
Class: owner. Ledger: QD-1567. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The member's-device view, for the mail service alone (one evaluator), never for evs, gkm or the log

## storage-plan-remove-client-signed
Class: owner. Ledger: QD-1568. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `remove-client {signed}`: a Signed SidecarRevoke, a MemberRevoke, or a SidecarRevoke inside an AuthorityProposal, verified under the caller's binding key, its subject the caller's member's or the caller an Owner, Admin or IT admin by api's rows, `unpaired` refused, applied as a sidecar-kind removal so the identity turns revoked

## storage-plan-renewal-handback
Class: owner. Ledger: QD-1569. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: api reopens only on an adopt call: the holder's continuation through `VerifyContinuation`, or an Owner device's empty continuation pinned at api's tip, which its own verified pin attests; the caller is an untagged, not read_only device client whose sidecar the run admits standing at its tip (site loss's uploader rule)

## storage-plan-same-id-readmission
Class: owner. Ledger: QD-1570. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: A replacement is allowed only with the same identity key, rewriting capabilities, admitted_at and live_since at the new position, written into DESIGN-DETAILS before M2's freeze Why: The removal direction stays held with D-TEAM-42's clause (STORAGE-814.md section 9).

## storage-plan-sidecar-hint-route
Class: owner. Ledger: QD-1571. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The UUID form subscribers already match, and any sidecar client as caller, bounded by 600 items a minute per network

## storage-plan-skipped-repos
Class: owner. Ledger: QD-1572. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: It stays readable and writable at its source, the device routing that repo to the old store's holder (its own island, or the old holder while it lives), with the bar standing

## storage-plan-spent-direct-path
Class: owner. Ledger: QD-1573. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: On `evs/store` Find answers a spent caller a ticket marked direct-only, and the dialer refuses a relayed path for it

## storage-plan-store-layout-files
Class: owner. Ledger: QD-1574. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Top-level `lock`, `.tmp/` and `sequence` beside `format` and `migrate/` (every object key holds a `/` and starts with a family, so none collides), and a directory sync that fails after its rename poisons the store, every call failing until it is reopened

## storage-plan-task-ids
Class: owner. Ledger: QD-1575. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Mint one task per track that binds an invariant: EVS1-M2-51 (storage-conformance, FI-31), EVS1-M2-52 (storage-migrate-engine, FI-33), TEAM-M2-22 (storage-log-sequencer, FI-34), ENC-M8-01 (cloud-e2e, FI-35), and take the owner's EVS1-M5-01 for storage-queue (FI-32, S14), with the entries STORAGE-814.md section 5 writes Why: It gives the catalog and S14 real owners at the least ledger cost, and T82 sets the oracles if design-merge-814 wrote placeholders.

## storage-plan-tls-grant-expiry
Class: owner. Ledger: QD-1576. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: `SocketRegistration.grant_expire_millis`, capped by the service at 7 days (24 h on probation) and carried as the ticket's `grant_expire_time_millis`, with a sock-1 row through design-records

## storage-plan-unpair-in-turn
Class: owner. Ledger: QD-1577. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: On receipt the device refuses the peer locally at once (no signature needed) and files its own revocation at its person's answer to the notice Why: with option 2 put to the owner as a design change if wanted. It touches D-TEAM-42's proposed text only in narrowing.

## storage-plan-upgrade-before-adoption
Class: owner. Ledger: QD-1578. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Community's rules (exchange, gates, enrollment) apply while api holds no entry 0 and the network has Community-enrolled sidecars (`model.NetworkLogLocal`)

## storage-plan-vpn-community-handoff
Class: owner. Ledger: QD-1579. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: The hand-off also carries the config repo's gkm objects and each paired peer's reach answer, each verified as gkm's and the pairing route's answers are

## storage-plan-wire-numbers
Class: owner. Ledger: QD-1580. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Take them as section 3 and each track write them Why: as tls-signin-plan-wire-numbers did for 811 to 813.

## storage-plan-wizard-hosted-room
Class: owner. Ledger: QD-1581. Decided by the owner on 2026-12-01: 1 (the recommendation) (the recommendation).
Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: QuotaLimits gains the hosted `stored_byte_count`, which api-13 already sees

## owner-build-gates-1202
Class: owner. Ledger: QD-1626. Decided by the owner on 2026-12-02: the owner's own answer (not the recommendation).
The owner, asked whether the harness handoff's machine rules (builds and tests one at a time, only at a 1-minute load of 60 or less with 30% memory free, pausing under 35 GB free on /) should bind the six lanes, answered on 2026-12-02: "No gates, move as fast as possible". No lane, track or helper gates its builds or tests on load, memory or that disk threshold; the six lanes run in parallel at full speed. The disk keeper and the 10 GB disk alarm stay, as they protect the machine from filling up.

## simplify-s-gov-3
Class: owner. Ledger: QD-1673. Decided by the owner on 2026-12-02: Scale with load (not the recommendation).
The owner answered S-GOV-3 on 2026-12-02: Scale with load. Keep all of check's test rules; scale every fixed test timeout by one load-based time factor in tip-check and landcheck.

## simplify-d-quota-18
Class: owner. Ledger: QD-1680. Decided by the owner on 2026-12-02: Adopt D-QUOTA-18 (not the recommendation).
The owner answered D-QUOTA-18 on 2026-12-02: Adopt D-QUOTA-18. The owner adopted D-QUOTA-18: a fall to Community is a chosen downgrade only when the market records the customer's own cancellation; else a lapse, read once and kept. DowngradeGraceSettings.ChosenEndReasons = {customer_cancel} (storage T28).

## simplify-d-bridge-30
Class: owner. Ledger: QD-1681. Decided by the owner on 2026-12-02: Adopt D-BRIDGE-30 (not the recommendation).
The owner answered D-BRIDGE-30 on 2026-12-02: Adopt D-BRIDGE-30. The owner adopted D-BRIDGE-30: Community's block and addresses are derived; no block choice on Community (ur bridge block refused there). Storage T17 turns bridgeAddressPolicy's narrowing on, with the signed Community marker.

## simplify-d-team-42-removal
Class: owner. Ledger: QD-1682. Decided by the owner on 2026-12-02: End unpaired, re-pair (not the recommendation).
The owner answered D-TEAM-42-REMOVAL on 2026-12-02: End unpaired, re-pair. The owner declined D-TEAM-42's removal clause: removing a store indexer down to one device leaves the other devices as unpaired islands, re-paired by the ordinary route. Sidecar.FilePairedAdmission's re-admission path is not built (storage T48).

## simplify-d-mail-22
Class: owner. Ledger: QD-1683. Decided by the owner on 2026-12-02: Adopt D-MAIL-22 (not the recommendation).
The owner answered D-MAIL-22 on 2026-12-02: Adopt D-MAIL-22. The owner adopted D-MAIL-22's phone clause: with a phone as receiver, a paired desktop proves its own sends and the receiver files the copies; mailRemoteSendModeFor answers the desktop-proves route and the queued receiver_outbox route is not built (storage T77).

## simplify-mail-paired-wakes
Class: owner. Ledger: QD-1684. Decided by the owner on 2026-12-02: Add a wake now (not the recommendation).
The owner answered MAIL-PAIRED-WAKES on 2026-12-02: Add a wake now. The owner chose to push-wake a closed paired app on new mail in v1 (mail-paired-wakes moves from Later into v1).

## sig-plan-delegation-row-key
Class: owner. Ledger: QD-1729. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Keep field 9, but hold the key's hash: rename it `pubkey_sha256`. The whole key stays in the Delegation statement and is found by `delegation_id`, as any signed statement is. Why: Option 1. Name the design's mismatch in the report and let design-records write the new fence.

## sig-plan-share-pin-name
Class: owner. Ledger: QD-1730. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Follow the fence: field 3 is the key's hash, named `share_key_sha256`, and the full key is fetched by hash (from the Signed's public_key). Why: Option 1, and tell design-records to fix the prose.

## sig-plan-safety-number-input
Class: owner. Ledger: QD-1731. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Use the key's 32-byte hash (the same hash rows and links use) for both the safety number and the pairing number. Cost: the numbers shown before and after the change differ, which is fine since nothing has shipped. Why: Option 1. It changes what two people compare, so please tell the owner it was recorded. The hash already binds the whole key, and "both 32 bytes" stays true. Test networks are made again anyway.

## sig-plan-device-key-source
Class: owner. Ledger: QD-1732. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Config writers put the signer's whole key in `Signed.public_key` on base headers (one per fold, small) and on a SidecarRevoke, Suspend, Unsuspend and GrantRevoke. The posture keeps each key by hash, checked, and never asks. Why: Option 1. The device role stays able to check everything it stores by itself.

## sig-plan-mls-dark
Class: owner. Ledger: QD-1733. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Let the credential carry the whole new key and a double identity signature, checked like any Signed. Cost: larger credential in the dark code, and the tests change. Why: Option 1. It keeps one rule for every signature. MLS's freeze, with ML-DSA signatures, stays later.

## sig-plan-proof-session
Class: owner. Ledger: QD-1734. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): The proof is over the session that opened the peer's Hello frame (the one its `Peer` belongs to). `Peer` carries that session's epoch, and each side checks its own session, as §6.4 says. A Hello ends when that session's epoch ends. Why: Option 1, with both sides using the exporter of the session that carried the frame they check. The connect track (C25) exposes it through `Peer`.

## sig-plan-key-lookup-scope
Class: owner. Ledger: QD-1735. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Look only at the caller's network: the identity rows first (compute each key's hash over the network's rows and bindings in the request, at most a few thousand), then the network's own base and statement objects. A per-process cache (no storage) keeps the answers. Unknown: 404. Why: Option 1.

## sig-plan-enclave-identity-key
Class: owner. Ledger: QD-1736. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): The enclave's identity key is a double key like any sidecar's. `EnclavePublicKeys.identity_public_key` and H hold its 32-byte hash, so H and the evidence keep their sizes. The whole key rides in the setup statement's Signed.public_key. Why: Option 1. Please tell the compute planner, so DESIGN-COMPUTE §11.7 follows it. Under Option 1 the field and H keep their 32 bytes, so enc-m14-07, enc-m14-15 and cloud-enclave-provider may go on if they treat the field as 32 opaque bytes. Option 3 would change their formats.

## storage-fault-catalog-tier-rule-reruns
Class: owner. Ledger: QD-1751. Accepted under the owner's standing acceptance on 2026-12-03; the owner was not asked.
Option 1, the recommendation, accepted by the orchestrator under the owner's standing acceptance (the owner was not asked): Keep the ten cases, and add one track that writes them on an island (after storage-log-sequencer and storage-island-genesis), with the network store's runs added by the M5 tracks — one more M2 track Why: Option 1. It is the only one where a rerun nobody wrote reads missing, row by row, and it keeps FS-98's gate where the rule puts it.

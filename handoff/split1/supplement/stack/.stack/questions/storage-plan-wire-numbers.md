# Does the build take the storage plan's wire numbers and names, which DESIGN.md does not write?

**Answer (owner, 2026-12-01; ledger QD-1580).** 1 (the recommendation) (the recommendation). Option 1, the recommendation, accepted under the owner's standing acceptance of recommended options, planning owner decisions 814 to 817: Take them as section 3 and each track write them Why: as tls-signin-plan-wire-numbers did for 811 to 813.
Track: storage-wire   Milestone: M2 (formats freeze with store format 1)   Blocks: storage-wire's declarations and every track that codes to them
Ids: §6.11, §7.8, §9.5, §11.12, §11.13.1, D-EVS-77, D-EVS-79, D-SOCK-17, D-SOCK-22, D-LSTN-14, D-ENC-20

**Context.**
- Unfenced in DESIGN.md and needed by the tracks: evs.proto's `EvsRepoState` ARRIVING, MOVING and MOVED,
  `EvsRepoObject.migration_id` and `moved_to`, refusal codes MOVING and MOVED, `EvsMigrateRequest`, `EvsObjectsReply`,
  `EvsMoveRequest`, `EvsStoreObjectsReply`; signed.proto's `SIGNED_EVS_MOVED = 0x1405` and `SIGNED_EVS_STORE_MANIFEST
  = 0x1406`, which §6.11 writes in a comment; a new protocol/storage.proto with `EvsStoreManifest`, `EvsStoreStatus`,
  `StorageMigrateRecord` and `StoreOpen`.
- Also `AuthKeyBundle.holder_sidecar_id = 8` (§7.8's text), `SocketRegistrationClaim.store_genesis = 7`,
  `ListenersResult.asker_view = 3` (M13a), `EnclaveBootstrap.cloud = 9`, provider codes 9 `gcp` and 10 `aws`, the
  protocol string `evs-store` version 1, and JSON bodies for the pairing route, the listeners list and remote mail.
- STORAGE-814.md section 3 lists them; each unfenced one goes into testUnfencedFence naming this question.

**Options.**
1. Take them as section 3 and each track write them — design-records folds them later
2. Ask the owner for each number before building — holds storage-wire and every track behind it
3. Proto messages for the device-to-device JSON bodies too — more fenced wire for bodies the design does not fence

**Recommendation.** Option 1, as tls-signin-plan-wire-numbers did for 811 to 813.

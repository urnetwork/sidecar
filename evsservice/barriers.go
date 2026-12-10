// Every barrier evsservice calls (§22.4, §22.8): the names a fault schedule holds, listed once here so a schedule
// and the code agree. EVS1-M2-07 opened this file and each later evs task appends its own (CONTRACTS.md C-21).
//
// A name is evs.<part>.<point>, with .before and .after around a linearization point or a step a schedule orders.
// A key says which instance is held: a repo's id for a repo's step, and <repo>:<ref> for a ref's, each id in
// sidecar.EvsKeyId's form. EVS1.md writes the ref key <repo>/<ref>, but sidecartest's driver refuses a slash as a
// path (I-13), so the pair takes a colon, which its pattern allows; a batch's is its minute, instance and seq in
// hex. Keys are opaque ids, never a token path or a name.
//
// Each hook may block for as long as a schedule holds it, so none is called with a state lock held.

package evsservice

import (
	"encoding/hex"
	"fmt"

	"github.com/urnetwork/sidecar"
)

// EVS1-M2-07: placement and the repo/ creation (§11.8's placement row; FS-63), keyed by the repo.
const (
	// Around place/'s If-None-Match on the first cluster: two creators race here.
	BarrierPlacePutBefore = "evs.place.put.before"
	BarrierPlacePutAfter  = "evs.place.put.after"
	// Around repo/'s If-None-Match on the placed cluster, after place/ landed.
	BarrierRepoPutBefore = "evs.repo.put.before"
	BarrierRepoPutAfter  = "evs.repo.put.after"
)

// EVS1-M2-08: the head and its cache (§11.8, §11.9), keyed by <repo>:<ref>, and batches, keyed by the batch.
const (
	// Around a cluster GET of a head.
	BarrierHeadReadBefore = "evs.head.read.before"
	BarrierHeadReadAfter  = "evs.head.read.after"
	// Around a head's If-Match or If-None-Match: the commit point of every push and the fence of every write that
	// commits nothing.
	BarrierHeadCasBefore = "evs.head.cas.before"
	BarrierHeadCasAfter  = "evs.head.cas.after"
	// Around {evsh_}'s write after a commit.
	BarrierHeadCacheWriteBefore = "evs.head.cache_write.before"
	BarrierHeadCacheWriteAfter  = "evs.head.cache_write.after"
	// Around a batch's PUT: every record waiting on it is in flight here.
	BarrierBatchPutBefore = "evs.batch.put.before"
	BarrierBatchPutAfter  = "evs.batch.put.after"
)

// EVS1-M2-09: index entries (§11.7), keyed by <repo>:<ref>.
const (
	// Around an entry's GET, which §11.7's newest rule combines with the head read before it.
	BarrierEntryReadBefore = "evs.entry.read.before"
	BarrierEntryReadAfter  = "evs.entry.read.after"
	// Around the HEADs of a path's prefixes while the head lists sources (§11.6's read row).
	BarrierEntryStateBefore = "evs.entry.state.before"
	BarrierEntryStateAfter  = "evs.entry.state.after"
)

// EVS1-M2-10: folds, markers and log pages (§11.7, §11.8 step 6), keyed by <repo>:<ref>.
const (
	// Around a fold's wait for its P2 budget: FS-58's first fold held in P2's queue while a second folds its range.
	BarrierFoldAcquireBefore = "evs.fold.acquire.before"
	BarrierFoldAcquireAfter  = "evs.fold.acquire.after"
	// Around each entry write of a fold: a folded version's, a delta's or a marker's If-Match or If-None-Match, each
	// carrying the stale rule's deadline.
	BarrierFoldEntryWriteBefore = "evs.fold.entry_write.before"
	BarrierFoldEntryWriteAfter  = "evs.fold.entry_write.after"
	// Around the LIST of the current epoch's entries below a removed path, which follows the path's own marker.
	BarrierFoldListBefore = "evs.fold.list.before"
	BarrierFoldListAfter  = "evs.fold.list.after"
	// Around a page-out's log/<n> create.
	BarrierLogPagePutBefore = "evs.log_page.put.before"
	BarrierLogPagePutAfter  = "evs.log_page.put.after"
)

// EVS1-M2-44: the fold's source deletes (DESIGN-DETAILS 9.2.6), keyed by <repo>:<ref>.
const (
	// Around each DELETE of a source copy a current entry supersedes, or of a key below a removed directory in a
	// named source: a fold killed between its PUT and its DELETE holds here.
	BarrierFoldSourceDeleteBefore = "evs.fold.source_delete.before"
	BarrierFoldSourceDeleteAfter  = "evs.fold.source_delete.after"
)

// EVS1-M2-12: a push's steps (§11.8), keyed by <repo>:<ref>. The head's own CAS and read keep EVS1-M2-08's names.
const (
	// An attempt that has arrived and parsed its body, before step 4: FS-113's attempt held before its handler runs,
	// while the lb's re-send is refused and recorded.
	BarrierPushArrive = "evs.push.arrive"
	// Around step 4's reads: the head, then the one round after it.
	BarrierPushStep4Before = "evs.push.step4.before"
	BarrierPushStep4After  = "evs.push.step4.after"
	// Around step 6: the new slots, then the record's batch write (QD-806), before step 7 may issue.
	BarrierPushStep6Before = "evs.push.step6.before"
	BarrierPushStep6After  = "evs.push.step6.after"
	// Around one new slot's If-None-Match at step 6.
	BarrierPushSlotPutBefore = "evs.push.slot_put.before"
	BarrierPushSlotPutAfter  = "evs.push.slot_put.after"
	// Around the record's append at step 6, after the slot round (QD-806): an attempt held at .before has its new
	// slots stored and no record naming them.
	BarrierPushRecordBefore = "evs.push.record.before"
	BarrierPushRecordAfter  = "evs.push.record.after"
	// Around a takeover's DELETE of the object its refused statement left, settled and naming its LastModified
	// (DESIGN-DETAILS 14.2.4): two retokens of one statement are held here.
	BarrierPushSlotTakeBefore = "evs.push.slot_take.before"
	BarrierPushSlotTakeAfter  = "evs.push.slot_take.after"
	// Around the refuse row's recording CAS: the push's refusal fence.
	BarrierPushRefuseBefore = "evs.push.refuse.before"
	BarrierPushRefuseAfter  = "evs.push.refuse.after"
	// Around step 8, off the reply path: the sequence, hints, usage, the head cache and the fold trigger.
	BarrierPushStep8Before = "evs.push.step8.before"
	BarrierPushStep8After  = "evs.push.step8.after"
)

// EVS1-M2-13: parts, the seal and the git-mode lease (§11.8), keyed by <repo>:<ref>. A seal's head CAS keeps
// EVS1-M2-08's names, and its parts' round and record EVS1-M2-12's step names.
const (
	// Around a part's batch append: FS-9's orders and a kill between parts hold here.
	BarrierPartAppendBefore = "evs.part.append.before"
	BarrierPartAppendAfter  = "evs.part.append.after"
	// Around the lease's head CAS: FS-5's lease cases race a commit or a refusal fence here.
	BarrierLeaseCasBefore = "evs.lease.cas.before"
	BarrierLeaseCasAfter  = "evs.lease.cas.after"
)

// EVS1-M2-14: the read API (§11.9), keyed by <repo>:<ref>.
const (
	// Around a read's head: the cached entry or the cluster GET, before its entries.
	BarrierReadHeadBefore = "evs.read.head.before"
	BarrierReadHeadAfter  = "evs.read.head.after"
	// Around a read's entry round: a reader paused across an evacuation or a fold holds here.
	BarrierReadEntriesBefore = "evs.read.entries.before"
	BarrierReadEntriesAfter  = "evs.read.entries.after"
	// EVS2-M10-08: before a read places the clock against a replaced versionless version's T (read_collected.go).
	BarrierReadCollected = "evs.read.collected"
)

// EVS2-M10-09: 5h's fence on a DROP's listed versions (check_dropped.go), keyed by <repo>:<ref>: after step 5 passed a
// push at a format-2 instance, fence included, and before steps 6 and 7, so a schedule commits a DROP while a push
// validated before it waits, and its step 7 past the window reruns 4 and 5 (FS-91 (b)).
const BarrierDropFence = "evs.drop.fence"

// QD-1394 (owner decision 780; read_fanout.go): a store read of a push attempt, a read request or a GET .../refs that
// finds every one of its attempt's EvsSettings.EntryReadConcurrency slots taken, as it starts to wait for one, keyed
// by the repo.
const BarrierReadSlotWait = "evs.read.slot_wait"

// EVS1-M6-01: the streams read (§11.9's streams row), keyed by the repo.
const (
	// Around its heads' reads, before its first frame.
	BarrierReadStreamsBefore = "evs.read.streams.before"
	BarrierReadStreamsAfter  = "evs.read.streams.after"
)

// EVS1-M2-19: repo/'s lifecycle (§11.12), keyed by the repo.
const (
	// Around a lifecycle transition's If-Match on repo/: a restore and a --now delete, or a restore and the 7-day
	// start, race here, and the store's order picks one.
	BarrierRepoCasBefore = "evs.repo.cas.before"
	BarrierRepoCasAfter  = "evs.repo.cas.after"
	// Around each step of a shred (shred.go): a schedule kills the worker at each.
	BarrierShredStepBefore = "evs.shred.step.before"
	BarrierShredStepAfter  = "evs.shred.step.after"
)

// EVS1-M2-17: the path-epoch copy (§11.6's copy row), keyed by <repo>:<ref>.
const (
	// Around each entry write of a copy: a move's If-None-Match, a carried directory's If-Match, a marker's If-Match,
	// each carrying the stale rule's deadline.
	BarrierCopyMoveBefore = "evs.copy.move.before"
	BarrierCopyMoveAfter  = "evs.copy.move.after"
)

// EVS2-M10-05: the migration's raise of repo/ to format 2 (§11.6's format row), keyed by the repo.
const (
	// Around the whole raise, its read, decision and If-Match on repo/: a raise killed at either resumes by its
	// push's next attempt, and two racing raises hold here.
	BarrierMigrateRaiseBefore = "evs.migrate.raise.before"
	BarrierMigrateRaiseAfter  = "evs.migrate.raise.after"
)

// EVSB-M2-11: hourly evacuation (§11.13's resolve, move and delete rows; I-EVS-7). The order a schedule holds:
// container, then each pidx/ entry, then the delete of what they replace, then a minute's batches.
const (
	// Around the fence of a pending record's ref, keyed by <repo>:<ref>. The head's own CAS keeps EVS1-M2-08's names.
	BarrierEvacuateFenceBefore = "evs.evacuate.fence.before"
	BarrierEvacuateFenceAfter  = "evs.evacuate.fence.after"
	// Around a pack's or parcel's PUT, keyed by the repo.
	BarrierEvacuateContainerPutBefore = "evs.evacuate.container_put.before"
	BarrierEvacuateContainerPutAfter  = "evs.evacuate.container_put.after"
	// Around each pidx/ entry's create, keyed by <repo>:<ref>.
	BarrierEvacuatePidxPutBefore = "evs.evacuate.pidx_put.before"
	BarrierEvacuatePidxPutAfter  = "evs.evacuate.pidx_put.after"
	// Around the delete of each parcel a pack replaced, its entries first, keyed by the repo.
	BarrierEvacuateParcelDeleteBefore = "evs.evacuate.parcel_delete.before"
	BarrierEvacuateParcelDeleteAfter  = "evs.evacuate.parcel_delete.after"
	// Around each batch's DELETE, keyed by the batch.
	BarrierEvacuateBatchDeleteBefore = "evs.evacuate.batch_delete.before"
	BarrierEvacuateBatchDeleteAfter  = "evs.evacuate.batch_delete.after"
	// Around the HEAD of a slot a dead record lists, and around its DELETE naming the LastModified that HEAD read
	// (DESIGN-DETAILS 14.2.5), keyed by <repo>:<slot>: a run stalled between the two is held here.
	BarrierEvacuateSlotHeadBefore   = "evs.evacuate.slot_head.before"
	BarrierEvacuateSlotHeadAfter    = "evs.evacuate.slot_head.after"
	BarrierEvacuateSlotDeleteBefore = "evs.evacuate.slot_delete.before"
	BarrierEvacuateSlotDeleteAfter  = "evs.evacuate.slot_delete.after"
)

// EVSB-M2-12 and EVSB-M2-13: the nightly pass and orphan GC by the evacuation horizon (DESIGN-DETAILS 2.2.4). The
// one order a schedule must hold is the horizon's LIST of pb/ before any LIST of pidx/ (twin GcReadsIndexFirst).
const (
	// Around a metadata cluster's horizon read, one LIST of pb/ with limit 1, keyed by the cluster.
	BarrierGcHorizonBefore = "evs.gc.horizon.before"
	BarrierGcHorizonAfter  = "evs.gc.horizon.after"
	// Around a repo's pidx/ reads: its LIST and the GETs of the entries GC reads, keyed by the repo.
	BarrierGcIndexBefore = "evs.gc.index.before"
	BarrierGcIndexAfter  = "evs.gc.index.after"
	// Around each DELETE the pass decided on a listing: an orphan segment's, keyed by <repo>:<segment>, a map part's
	// and a container's, keyed by <repo>:<ref> and the repo.
	BarrierGcDeleteBefore = "evs.gc.delete.before"
	BarrierGcDeleteAfter  = "evs.gc.delete.after"
)

// EVSB-M2-14: marker collection windows (§11.7's collect row), keyed by <repo>:<ref>.
const (
	// Around the head CAS that opens a window: collect {through, until_ms}, the fence raised.
	BarrierCollectOpenBefore = "evs.collect.open.before"
	BarrierCollectOpenAfter  = "evs.collect.open.after"
	// Around each marker's DELETE in an open window, and the deletes of what it carries.
	BarrierCollectDeleteBefore = "evs.collect.delete.before"
	BarrierCollectDeleteAfter  = "evs.collect.delete.after"
	// Around the head CAS that closes a window: collect.done set, the fence raised.
	BarrierCollectCloseBefore = "evs.collect.close.before"
	BarrierCollectCloseAfter  = "evs.collect.close.after"
)

// EVSB-M10-01 and EVSB-M10-02: the versionless purge and evacuation's sweep (§22.8's sites: the purge's certainty,
// its hold/ reread and each delete, and evacuation's staged decision).
const (
	// The committing process queued u's candidates, keyed by <repo>:<ref>.
	BarrierPurgeCertain = "evs.purge.certain"
	// Around the hold/ reread before each purge DELETE, keyed by <repo>:<ref>:<candidate>:<id>.
	BarrierPurgeHoldsBefore = "evs.purge.holds.before"
	BarrierPurgeHoldsAfter  = "evs.purge.holds.after"
	// Around each purge DELETE, keyed as the reread is.
	BarrierPurgeDeleteBefore = "evs.purge.delete.before"
	BarrierPurgeDeleteAfter  = "evs.purge.delete.after"
	// Around evacuation's decision for one staged segment: written to seg/ or dropped, keyed by <repo>:<segment>.
	BarrierEvacuateStagedBefore = "evs.evacuate.staged.before"
	BarrierEvacuateStagedAfter  = "evs.evacuate.staged.after"
	// Around each sweep DELETE, and each one-off pass's, keyed by <repo>:<segment> or <repo>:<slot>.
	BarrierSweepDeleteBefore = "evs.sweep.delete.before"
	BarrierSweepDeleteAfter  = "evs.sweep.delete.after"
)

// EVSB-M2-20: POST .../reseed (§11.13's re-seed row; QD-725). A re-seeded push runs the push route's steps and is held
// at their barriers, and a restorable repo's move to deleted at the repo CAS's.
const (
	// Around a re-seeded slot's If-None-Match, keyed by <repo>:<slot>, after the route read the ERASEs evs holds: an
	// ERASE that commits while the create is held finds no slot to rewrite.
	BarrierReseedSlotPutBefore = "evs.reseed.slot_put.before"
	BarrierReseedSlotPutAfter  = "evs.reseed.slot_put.after"
	// Around reseed/<repo>/<ref>'s write, the create or the replacement of an earlier statement, keyed by
	// <repo>:<ref>, after the route read the head the statement names.
	BarrierReseedStatementPutBefore = "evs.reseed.statement_put.before"
	BarrierReseedStatementPutAfter  = "evs.reseed.statement_put.after"
	// A cross-log witness replacement after its repo/ reservation, keyed by <repo>:<ref>.
	BarrierMigrateWitnessPutBefore = "evs.migrate.witness_put.before"
	// A whole arrival registered a witness but has yet to publish it to the private verified listing, keyed by repo.
	BarrierWholeWitnessRegistered = "evs.migrate.whole_witness.registered"
	// A whole arrival completed its preliminary checks and is about to seal the registration revision, keyed by repo.
	BarrierWholeWitnessBeforeSeal = "evs.migrate.whole_witness.before_seal"
	// Around a part call's EVS_BATCH_RESEED record of a re-seeded push in parts (QD-818, QD-836), keyed by <repo>:<ref>,
	// after its 5a read of the head: a call held here writes a record no seal names yet, and a seal of the push that
	// commits meanwhile leaves it for evacuation.
	BarrierReseedPartAppendBefore = "evs.reseed.part_append.before"
	BarrierReseedPartAppendAfter  = "evs.reseed.part_append.after"
)

// EVSB-M10-03: the drop job (drop_job.go; DESIGN-DETAILS 10.6's drop_job_test.go row), keyed by the repo: F0 to F9's
// sites in the order the job meets them. refs, head and delete are mark's, verify's and the deletes' (EVSB-M10-04,
// -05, -06), which fire them around the LIST of head/, each head's read (keyed by <repo>:<ref>) and each DELETE.
const (
	// Around the start CAS (F1), after its reads of the ref's history for a cancel and of the lock.
	BarrierDropStartBefore = "evs.drop.start.before"
	BarrierDropStartAfter  = "evs.drop.start.after"
	// Around resolve (F2), before snap-0 and the move to phase horizon (F3).
	BarrierDropResolveBefore = "evs.drop.resolve.before"
	BarrierDropResolveAfter  = "evs.drop.resolve.after"
	// Around the round's horizon read, its one LIST of pb/ (F4), before any LIST of head/.
	BarrierDropHorizonBefore = "evs.drop.horizon.before"
	BarrierDropHorizonAfter  = "evs.drop.horizon.after"
	// Around the LIST of head/ mark and verify each make (F5, F6).
	BarrierDropRefsBefore = "evs.drop.refs.before"
	BarrierDropRefsAfter  = "evs.drop.refs.after"
	// Around mark's scan (F5).
	BarrierDropMarkBefore = "evs.drop.mark.before"
	BarrierDropMarkAfter  = "evs.drop.mark.after"
	// Around verify's scan (F6).
	BarrierDropVerifyBefore = "evs.drop.verify.before"
	BarrierDropVerifyAfter  = "evs.drop.verify.after"
	// Around each head read from the cluster by mark and verify.
	BarrierDropHeadBefore = "evs.drop.head.before"
	BarrierDropHeadAfter  = "evs.drop.head.after"
	// Around each DELETE (F7 to F9).
	BarrierDropDeleteBefore = "evs.drop.delete.before"
	BarrierDropDeleteAfter  = "evs.drop.delete.after"
	// Around the CAS that moves a job a hold stopped to held, its record leaving the slot for the held jobs (QD-1127).
	BarrierDropHeldBefore = "evs.drop.held.before"
	BarrierDropHeldAfter  = "evs.drop.held.after"
	// Around the CAS by which a held job whose holds ended takes the free slot back for its round (QD-1127).
	BarrierDropTakeBefore = "evs.drop.take.before"
	BarrierDropTakeAfter  = "evs.drop.take.after"
)

// A repo's barrier key.
func barrierRepoKey(repoId sidecar.Id) string {
	return sidecar.EvsKeyId(repoId)
}

// A ref's barrier key: <repo>:<ref>.
func barrierRefKey(repoId sidecar.Id, refId sidecar.Id) string {
	return sidecar.EvsKeyId(repoId) + ":" + sidecar.EvsKeyId(refId)
}

// A segment's barrier key: <repo>:<segment id in hex>.
func barrierSegmentKey(repoId sidecar.Id, segmentId []byte) string {
	return sidecar.EvsKeyId(repoId) + ":" + hex.EncodeToString(segmentId)
}

// A slot's barrier key: <repo>:<slot>.
func barrierSlotKey(repoId sidecar.Id, slotId sidecar.Id) string {
	return sidecar.EvsKeyId(repoId) + ":" + sidecar.EvsKeyId(slotId)
}

// A batch's barrier key: <minute>-<instance>-<seq> in hex, unique as its key is.
func barrierBatchKey(minute uint32, instance uint32, seq uint32) string {
	return fmt.Sprintf("%08x-%08x-%08x", minute, instance, seq)
}

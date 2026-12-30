// Step 5's refusals (§11.8, EVS1-M2-11): each reason a check refuses for, with its code from §11.8's fixed table
// (EVS-FORMAT.md's refusal codes, sidecar.EvsRefusalStatus) and how it lives under §11.8's refuse row:
//
//   - final: the head or a terminal repo/ state settles it for good, so it is answered and never recorded: 5c's
//     shredding and ref rules, 5d's pins against the head and off evs's chain, 5e's epoch, map source and tail, 5f,
//     and 5g's path and removal checks. So is the reseed mode's 409 SEGMENT_STALE: that mode records no refusal, and a
//     later try uploads the segment anew;
//   - recorded: evs first records it in the head by one CAS (EVS1-M2-12's refuse row), so no later attempt of the
//     push id commits: 5b's time, 5c's scope, keying, deleted state and storage limit, 5d's predicate and its
//     rule-set pin (DESIGN-DETAILS 16.2.9: one process's state settles it, not the head), 5e's map parts,
//     EPOCH_SOURCES_FULL and a mapper's block's PATH_EPOCH_DUE, 5g's DIRECTORY_FULL, 5h, and
//     FORMAT_UNSUPPORTED (plan-EVS1-format-unsupported#2);
//   - nothing: a 400, 429 or 503 that refuses nothing, which the client retries with the same statement.
//
// A recorded reason's code lies in 1 to 63 and a reason that refuses nothing has one from 128; a final reason's lies
// below 128, since a recordable code is also final in a case the refuse row names (5d's GATE_CLOSED for a pin below
// the head's). This table is the one place a check chooses its code.
//
// Signature and identity failures refuse nothing: a recorded refusal is keyed by the push id, so recording one for a
// statement some other caller replayed with a bad signature would let that caller block the push.

package evsservice

import (
	"fmt"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// How a refusal lives (§11.8's refuse row).
type EvsRefusalFate int

const (
	// The head or a terminal repo/ state settles it: answered, never recorded.
	EvsRefusalFinal EvsRefusalFate = iota + 1
	// Recorded in the head by one CAS before it is answered.
	EvsRefusalRecorded
	// Refuses nothing: the client retries the same statement.
	EvsRefusalNothing
)

// Why a check refused.
type EvsCheckReason int

const (
	// 5b: a statement, payload or part that does not hold format 1's shape or its hashes.
	EvsCheckReasonInvalid EvsCheckReason = iota + 1
	// 5b: a format-2 construct, answered with needs_format 2.
	EvsCheckReasonFormatUnsupported
	// 5b: a statement of another repo than the route's.
	EvsCheckReasonRepoMismatch
	// 5b: signed by another sidecar or client than the token's.
	EvsCheckReasonSignerMismatch
	// 5b: no identity key for the signer, or a signature that does not verify.
	EvsCheckReasonSignature
	// 5b: time_ms older than its bound.
	EvsCheckReasonTimeStale
	// 5b: time_ms further ahead of evs's clock than its bound.
	EvsCheckReasonTimeAhead

	// 5c: repo/ keying.
	EvsCheckReasonRepoKeying
	// 5c: repo/ deleted.
	EvsCheckReasonRepoDeleted
	// 5c: repo/ shredding or shredded.
	EvsCheckReasonRepoShredding
	// 5c: a format-2 repo/ on this format-1 binary, answered 503 (plan-EVS1-format-unsupported#4).
	EvsCheckReasonRepoFormat
	// 5c: the token's rights on the repo do not cover the push.
	EvsCheckReasonScope
	// 5c: the refs table: a ref kind, mode, owner or id it may not have, a mode or kind other than the head's, an
	// overlay on a file-mode ref, an IMMUTABLE ref's non-DELETE, or a flag its ref kind does not take.
	EvsCheckReasonRefRule
	// 5c: a creates-only ref, or a BASE or CONSUME, whose change is not of its kind: answered naming the paths.
	EvsCheckReasonChangeShape
	// 5c: the storage limit (§11.13, §20.7).
	EvsCheckReasonQuota
	// 5c: a quota's rate, which refuses nothing.
	EvsCheckReasonQuotaRate
	// 5c: the storage limit while the repo's cluster stands at §19.9's cohort limit.
	EvsCheckReasonClusterFull
	// 5c: versioning 1 or 2 in a config or mailcfg repo, on a git-mode ref or on a creates-only ref (§11.7's refused
	// row): 409 VERSIONING, final, since repo kinds and ref modes never change (plan-EVS2-small-readings#3).
	EvsCheckReasonVersioningRef
	// 5c: versioning 1 in a repo whose lock stands in the authorization state evs validates against: 409 VERSIONING,
	// recorded, since a lock can change.
	EvsCheckReasonVersioningLocked
	// 5h: §11.7's citation rule (sidecar.EvsCheckCitation): 409 VERSIONING, recorded (§11.8's refuse row).
	EvsCheckReasonCitation
	// The payload's own bytes: a staged segment whose kind-5 header names another push (EVS-FORMAT.md's staged row),
	// 409 VERSIONING, final, since no attempt of the same bytes can pass.
	EvsCheckReasonVersioningPayload

	// 5d: §10.6's gate predicate fails against the newest state.
	EvsCheckReasonGateClosed
	// 5d: a pin below the head's, or at the head's version under another chain or commitment.
	EvsCheckReasonPinBelowHead
	// 5d: a push that creates or re-creates a shared ref, its auth pin below the position of the repo's newest prefix
	// rule set in the state (DESIGN-DETAILS 16.2.9, QD-803).
	EvsCheckReasonPinBelowRules
	// 5d: a generation pin whose commitment or group is not gen/<g>'s, or an auth pin off evs's chain.
	EvsCheckReasonPinForked
	// 5d: the authorization state or the generation record is not held yet, or the push's pin is above the state.
	EvsCheckReasonGateUnknown

	// 5e: an epoch other than the head's current one.
	EvsCheckReasonPathEpoch
	// 5e: a creation before block_until_ms, a mapper's block (§11.6's block row); no due blocks creation (QD-1046).
	EvsCheckReasonPathEpochDue

	// 5f: git mode, a base other than the head's version.
	EvsCheckReasonNonFastForward
	// 5f: file mode, a base below v - 63 or past v, or a base chain the history does not hold.
	EvsCheckReasonBaseStale
	// 5f: git mode, another push's live seal lease.
	EvsCheckReasonLeaseHeld

	// 5g: a changed path whose newest version is not its base_entry_version.
	EvsCheckReasonPathConflict
	// 5g: a new version off §11.7's versions rule.
	EvsCheckReasonVersionRule
	// 5g: §11.7's two-way check of a removed directory.
	EvsCheckReasonDirectoryRemoved
	// 5g: a directory past 4,096 children or 448 KiB of name table.
	EvsCheckReasonDirectoryFull

	// 5h: a receipt that does not verify, is another repo's or signer's, or is missing for a new segment.
	EvsCheckReasonReceiptInvalid
	// 5h: a receipt 24 h old or more.
	EvsCheckReasonSegmentGone
	// 5h in the reseed mode: a segment at seg/ whose date lets orphan GC take it before the push is indexed (reseed.go).
	EvsCheckReasonSegmentStale
	// 5h: a segment a new version names that is neither this push's upload nor named by a version step 4 read.
	EvsCheckReasonSegmentUnknown
	// 5h: a slot a new version names that is neither this push's nor named by a version step 4 read.
	EvsCheckReasonSlotUnknown
	// Step 6: a new slot that exists past 23 h, or holds another push's bytes (§11.8 step 6).
	EvsCheckReasonSlotStale
	// 5h: an ERASE naming no key its slots still hold (§11.12).
	EvsCheckReasonNothingToErase
	// 5h: a CLOSURE that creates, removes or writes a directory, omits a replaced version's slot from its list, or
	// grows a chain past Padmé of the one it replaces (§11.12's rekey row): 409 naming the paths.
	EvsCheckReasonClosureShape

	// 5e, a PATH_EPOCH: two sources standing, every epoch being batched (§11.6's commit row; QD-1046), or three, the
	// most a head lists.
	EvsCheckReasonEpochSourcesFull
	// 5e, a PATH_EPOCH: its map's parts not all standing under 24 h old.
	EvsCheckReasonMapParts
	// A replayed version that this store can judge only once its own path-epoch copy has ended (reseed.go;
	// §11.13.1's epochs row): 429 WAIT, refusing nothing.
	EvsCheckReasonCopyRunning
	// 5e, a PATH_EPOCH: its map's source past the head, below what the window and the log pages just under it hold,
	// under another chain, or of an epoch no longer current (DESIGN-DETAILS 9.2.6's between fence), so the mapper
	// maps again; or a map part's key already holding another part.
	EvsCheckReasonMapSource
	// 5e, a PATH_EPOCH: creations after its map's source that its tail does not move: 409 naming them.
	EvsCheckReasonTailMissing

	// A rule another task owns and has not supplied (PushView's seams), or a read step 4 did not give: refused 503,
	// so nothing commits unchecked and nothing is settled against the push.
	EvsCheckReasonUnchecked

	// 5c, a CUT (§11.12's cut row; EVS2-M10-11): one that changes anything but one file, created or replaced as one
	// staged record of versioning 2, or that carries another push kind's flag: 409 naming the paths, final.
	EvsCheckReasonCutShape
	// 5d: a CUT's or an index push's index_epoch below the head's (§11.8's refuse row): 409 INDEX_EPOCH, final, since
	// a head's index_epoch never falls.
	EvsCheckReasonIndexEpochBelow
	// 5d: a CUT's or an index push's index_epoch above the head's: 409 INDEX_EPOCH, recorded, since a later CUT could
	// bring the head there.
	EvsCheckReasonIndexEpochAbove

	// 5c, a DROP (§11.7's refused row; EVS2-M10-09): a DROP or its cancel in a config or mailcfg repo, whose replaying
	// readers verify authority from every version: 409 DROP_KIND, final.
	EvsCheckReasonDropKind
	// 5c, a DROP: a ref that takes no drop, a git-mode ref, an overlay or a creates-only ref: 409 REF_MODE, final.
	EvsCheckReasonDropRefMode
	// 5c, a DROP in an owner-bound repo whose signer is not a consented, not-read-only device of its owner (D-ACL-25):
	// 409 DROP_CONSENT, recorded, since consent can change.
	EvsCheckReasonDropConsent
	// 5c, a DROP whose written lineage's head is a directory or versioning 2 (plan-EVS2-drop-path-visibility): 409
	// DROP_PATH, recorded.
	EvsCheckReasonDropPath
	// 5c, a DROP whose written lineage's head is versioning 1, or a drop under a standing lock: 409 VERSIONING,
	// recorded (plan-EVS2-small-readings#3).
	EvsCheckReasonDropVersioning
	// 5c, a cancel whose drop did not commit on this ref at cancels_version, is not pending, or whose window closes
	// within the cancel margin; a drop whose not_before_ms is neither of its values (plan-EVS2-small-readings#2): 409
	// DROP_STATE, recorded.
	EvsCheckReasonDropState
	// 5h, a DROP's boundary rules (§11.7's boundary row, DESIGN-DETAILS 10.2.5): a written boundary that is not the
	// path's next version, of versioning 0 and self-contained, or a removed one that is not the standing removal, or a
	// change no written lineage names that is no index rewrite §11.14's drop row admits (QD-1078): 409 DROP_BOUNDARY,
	// recorded.
	EvsCheckReasonDropBoundary
	// 5h, a DROP's lists: their count, order, repeats or hash, or a written lineage's list missing the base step 4 read
	// (§11.7's action row): 409 DROP_LIST, recorded.
	EvsCheckReasonDropList
	// 5h's fence (DESIGN-DETAILS 10.2.7): a base, a deleted path or a reuse source that a DROP in the window lists, or
	// one below its entry's drop mark: 409 DROPPED, recorded on a head read from the cluster.
	EvsCheckReasonDropped
	// The reseed mode's 5a for a format-2 push evs holds while seg/ holds kind-5 content of a version of it the
	// re-seeded history replaces (reseed_format2.go): 409 VERSIONING, final, and recorded by no re-seed.
	EvsCheckReasonReseedReplaced
	// 5c's migration states (§11.12's Migration; storage-wire-readings, QD-1714): a repo at its cut-over answers a push
	// 409 MOVING, which refuses nothing, so the device's write queue keeps the statement for the destination, or for
	// the source again after an abort.
	EvsCheckReasonRepoMoving
	// A moved repo: 409 MOVED naming the destination's mode, final, the tombstone settling it for good.
	EvsCheckReasonRepoMoved
	// A repo arriving under a migration: every route but the migration's refused as keying's are, 409 REPO_KEYING,
	// never recorded, since the arrival's activation ends it.
	EvsCheckReasonRepoArriving
)

// One row of the table.
type evsCheckReasonRow struct {
	name string
	code protocol.EvsRefusalCode
	fate EvsRefusalFate
}

// The table. A reason whose code depends on what it carries (the storage limit's) names its usual code here, and the
// check that makes it picks among the codes evsQuotaRefusalReply does.
var evsCheckReasonRows = map[EvsCheckReason]evsCheckReasonRow{
	EvsCheckReasonInvalid:           {name: "invalid", code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, fate: EvsRefusalNothing},
	EvsCheckReasonFormatUnsupported: {name: "format_unsupported", code: protocol.EvsRefusalCode_EVS_REFUSAL_FORMAT_UNSUPPORTED, fate: EvsRefusalRecorded},
	EvsCheckReasonRepoMismatch:      {name: "repo_mismatch", code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, fate: EvsRefusalNothing},
	EvsCheckReasonSignerMismatch:    {name: "signer_mismatch", code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, fate: EvsRefusalNothing},
	EvsCheckReasonSignature:         {name: "signature", code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, fate: EvsRefusalNothing},
	EvsCheckReasonTimeStale:         {name: "time_stale", code: protocol.EvsRefusalCode_EVS_REFUSAL_TIME_STALE, fate: EvsRefusalRecorded},
	EvsCheckReasonTimeAhead:         {name: "time_ahead", code: protocol.EvsRefusalCode_EVS_REFUSAL_TIME_AHEAD, fate: EvsRefusalNothing},

	EvsCheckReasonRepoKeying:    {name: "repo_keying", code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, fate: EvsRefusalRecorded},
	EvsCheckReasonRepoDeleted:   {name: "repo_deleted", code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_DELETED, fate: EvsRefusalRecorded},
	EvsCheckReasonRepoShredding: {name: "repo_shredding", code: protocol.EvsRefusalCode_EVS_REFUSAL_SHREDDING, fate: EvsRefusalFinal},
	EvsCheckReasonRepoFormat:    {name: "repo_format", code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, fate: EvsRefusalNothing},
	EvsCheckReasonScope:         {name: "scope", code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE, fate: EvsRefusalRecorded},
	EvsCheckReasonRefRule:       {name: "ref_rule", code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE, fate: EvsRefusalFinal},
	EvsCheckReasonChangeShape:   {name: "change_shape", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, fate: EvsRefusalFinal},
	EvsCheckReasonQuota:         {name: "quota", code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_LIMIT, fate: EvsRefusalRecorded},
	EvsCheckReasonQuotaRate:     {name: "quota_rate", code: protocol.EvsRefusalCode_EVS_REFUSAL_RESOURCE_EXHAUSTED, fate: EvsRefusalNothing},
	EvsCheckReasonClusterFull:   {name: "cluster_full", code: protocol.EvsRefusalCode_EVS_REFUSAL_CLUSTER_FULL, fate: EvsRefusalRecorded},

	EvsCheckReasonVersioningRef:     {name: "versioning_ref", code: protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING, fate: EvsRefusalFinal},
	EvsCheckReasonVersioningLocked:  {name: "versioning_locked", code: protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING, fate: EvsRefusalRecorded},
	EvsCheckReasonCitation:          {name: "citation", code: protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING, fate: EvsRefusalRecorded},
	EvsCheckReasonVersioningPayload: {name: "versioning_payload", code: protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING, fate: EvsRefusalFinal},
	EvsCheckReasonReseedReplaced:    {name: "reseed_replaced", code: protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING, fate: EvsRefusalFinal},
	EvsCheckReasonRepoMoving:        {name: "repo_moving", code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVING, fate: EvsRefusalNothing},
	EvsCheckReasonRepoMoved:         {name: "repo_moved", code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, fate: EvsRefusalFinal},
	EvsCheckReasonRepoArriving:      {name: "repo_arriving", code: protocol.EvsRefusalCode_EVS_REFUSAL_REPO_KEYING, fate: EvsRefusalFinal},

	EvsCheckReasonGateClosed:    {name: "gate_closed", code: protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED, fate: EvsRefusalRecorded},
	EvsCheckReasonPinBelowHead:  {name: "pin_below_head", code: protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED, fate: EvsRefusalFinal},
	EvsCheckReasonPinBelowRules: {name: "pin_below_rules", code: protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED, fate: EvsRefusalRecorded},
	EvsCheckReasonPinForked:     {name: "pin_forked", code: protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED, fate: EvsRefusalFinal},
	EvsCheckReasonGateUnknown:   {name: "gate_unknown", code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, fate: EvsRefusalNothing},

	EvsCheckReasonPathEpoch:    {name: "path_epoch", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH, fate: EvsRefusalFinal},
	EvsCheckReasonPathEpochDue: {name: "path_epoch_due", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_EPOCH_DUE, fate: EvsRefusalRecorded},

	EvsCheckReasonNonFastForward: {name: "non_fast_forward", code: protocol.EvsRefusalCode_EVS_REFUSAL_NON_FAST_FORWARD, fate: EvsRefusalFinal},
	EvsCheckReasonBaseStale:      {name: "base_stale", code: protocol.EvsRefusalCode_EVS_REFUSAL_BASE_STALE, fate: EvsRefusalFinal},
	EvsCheckReasonLeaseHeld:      {name: "lease_held", code: protocol.EvsRefusalCode_EVS_REFUSAL_WAIT, fate: EvsRefusalNothing},

	EvsCheckReasonPathConflict:     {name: "path_conflict", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, fate: EvsRefusalFinal},
	EvsCheckReasonVersionRule:      {name: "version_rule", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, fate: EvsRefusalFinal},
	EvsCheckReasonDirectoryRemoved: {name: "directory_removed", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, fate: EvsRefusalFinal},
	EvsCheckReasonDirectoryFull:    {name: "directory_full", code: protocol.EvsRefusalCode_EVS_REFUSAL_DIRECTORY_FULL, fate: EvsRefusalRecorded},

	EvsCheckReasonReceiptInvalid: {name: "receipt_invalid", code: protocol.EvsRefusalCode_EVS_REFUSAL_INVALID, fate: EvsRefusalNothing},
	EvsCheckReasonSegmentGone:    {name: "segment_gone", code: protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE, fate: EvsRefusalRecorded},
	EvsCheckReasonSegmentStale:   {name: "segment_stale", code: protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_STALE, fate: EvsRefusalFinal},
	EvsCheckReasonSegmentUnknown: {name: "segment_unknown", code: protocol.EvsRefusalCode_EVS_REFUSAL_SEGMENT_GONE, fate: EvsRefusalRecorded},
	EvsCheckReasonSlotUnknown:    {name: "slot_unknown", code: protocol.EvsRefusalCode_EVS_REFUSAL_SLOT_UNKNOWN, fate: EvsRefusalRecorded},
	EvsCheckReasonSlotStale:      {name: "slot_stale", code: protocol.EvsRefusalCode_EVS_REFUSAL_SLOT_STALE, fate: EvsRefusalRecorded},
	EvsCheckReasonNothingToErase: {name: "nothing_to_erase", code: protocol.EvsRefusalCode_EVS_REFUSAL_NOTHING_TO_ERASE, fate: EvsRefusalRecorded},
	EvsCheckReasonClosureShape:   {name: "closure_shape", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, fate: EvsRefusalFinal},

	EvsCheckReasonEpochSourcesFull: {name: "epoch_sources_full", code: protocol.EvsRefusalCode_EVS_REFUSAL_EPOCH_SOURCES_FULL, fate: EvsRefusalRecorded},
	EvsCheckReasonMapParts:         {name: "map_parts", code: protocol.EvsRefusalCode_EVS_REFUSAL_MAP_PARTS, fate: EvsRefusalRecorded},
	EvsCheckReasonCopyRunning:      {name: "copy_running", code: protocol.EvsRefusalCode_EVS_REFUSAL_WAIT, fate: EvsRefusalNothing},
	EvsCheckReasonMapSource:        {name: "map_source", code: protocol.EvsRefusalCode_EVS_REFUSAL_MAP_SOURCE, fate: EvsRefusalFinal},
	EvsCheckReasonTailMissing:      {name: "tail_missing", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, fate: EvsRefusalFinal},

	EvsCheckReasonUnchecked: {name: "unchecked", code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, fate: EvsRefusalNothing},

	EvsCheckReasonCutShape:        {name: "cut_shape", code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT, fate: EvsRefusalFinal},
	EvsCheckReasonIndexEpochBelow: {name: "index_epoch_below", code: protocol.EvsRefusalCode_EVS_REFUSAL_INDEX_EPOCH, fate: EvsRefusalFinal},
	EvsCheckReasonIndexEpochAbove: {name: "index_epoch_above", code: protocol.EvsRefusalCode_EVS_REFUSAL_INDEX_EPOCH, fate: EvsRefusalRecorded},

	EvsCheckReasonDropKind:       {name: "drop_kind", code: protocol.EvsRefusalCode_EVS_REFUSAL_DROP_KIND, fate: EvsRefusalFinal},
	EvsCheckReasonDropRefMode:    {name: "drop_ref_mode", code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE, fate: EvsRefusalFinal},
	EvsCheckReasonDropConsent:    {name: "drop_consent", code: protocol.EvsRefusalCode_EVS_REFUSAL_DROP_CONSENT, fate: EvsRefusalRecorded},
	EvsCheckReasonDropPath:       {name: "drop_path", code: protocol.EvsRefusalCode_EVS_REFUSAL_DROP_PATH, fate: EvsRefusalRecorded},
	EvsCheckReasonDropVersioning: {name: "drop_versioning", code: protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING, fate: EvsRefusalRecorded},
	EvsCheckReasonDropState:      {name: "drop_state", code: protocol.EvsRefusalCode_EVS_REFUSAL_DROP_STATE, fate: EvsRefusalRecorded},
	EvsCheckReasonDropBoundary:   {name: "drop_boundary", code: protocol.EvsRefusalCode_EVS_REFUSAL_DROP_BOUNDARY, fate: EvsRefusalRecorded},
	EvsCheckReasonDropList:       {name: "drop_list", code: protocol.EvsRefusalCode_EVS_REFUSAL_DROP_LIST, fate: EvsRefusalRecorded},
	EvsCheckReasonDropped:        {name: "dropped", code: protocol.EvsRefusalCode_EVS_REFUSAL_DROPPED, fate: EvsRefusalRecorded},
}

// The reason's name, for the service log and metrics: a closed set.
func (self EvsCheckReason) String() string {
	if row, ok := evsCheckReasonRows[self]; ok {
		return row.name
	}
	return fmt.Sprintf("reason_%d", int(self))
}

// Every reason the table holds, in order.
func EvsCheckReasons() []EvsCheckReason {
	reasons := make([]EvsCheckReason, 0, len(evsCheckReasonRows))
	for reason := range evsCheckReasonRows {
		reasons = append(reasons, reason)
	}
	slices.Sort(reasons)
	return reasons
}

// What a check refused for, as the push route answers it. Its code and fate come from the table; the rest is what a
// reply carries beside them.
type EvsCheckRefusal struct {
	Reason EvsCheckReason
	Code   protocol.EvsRefusalCode
	Fate   EvsRefusalFate
	// What a 409 names, in the push's path epoch.
	Paths []sidecar.EvsTokenPath
	// A 429's or 503's wait, as retry_after_ms and Retry-After carry it. Zero leaves it to the route.
	RetryAfter time.Duration
	// FORMAT_UNSUPPORTED's needs_format.
	NeedsFormat uint32
	// The storage limit's, §20.7's QuotaRefusal.
	Quota *sidecar.QuotaRefusal
	// BASE_STALE on the caller's own deposit ref (plan-EVS1-deposit-head): the ref's head as the check read it.
	DepositHead *protocol.EvsDepositHead
	// MOVED's destination mode, as repo/ names it (§11.12's Migration).
	MovedTo protocol.EvsStoreMode
	// REPO_KEYING of a repo that the move of its whole store brings here.
	Arriving bool
	// What failed, for evs-7's line and the tests: no token path, name or id beyond what Paths already holds.
	Detail string
}

// The refusal reason makes, its code and fate from the table.
func newEvsCheckRefusal(reason EvsCheckReason, detail string) *EvsCheckRefusal {
	row, ok := evsCheckReasonRows[reason]
	if !ok {
		// a reason the table lacks fails closed as unchecked, refusing nothing
		row = evsCheckReasonRows[EvsCheckReasonUnchecked]
		reason = EvsCheckReasonUnchecked
	}
	return &EvsCheckRefusal{Reason: reason, Code: row.code, Fate: row.fate, Detail: detail}
}

// The reason, its code and what failed.
func (self *EvsCheckRefusal) Error() string {
	return fmt.Sprintf("evs check %s (%s): %s", self.Reason, self.Code, self.Detail)
}

// Whether the head must record it before it is answered.
func (self *EvsCheckRefusal) Recorded() bool {
	return self.Fate == EvsRefusalRecorded
}

// The EvsRefusalReply for pushId: its code, paths, wait, needs_format, quota and deposit head. recorded and outcome
// are the route's to set.
func (self *EvsCheckRefusal) Reply(pushId sidecar.Id) *protocol.EvsRefusalReply {
	reply := &protocol.EvsRefusalReply{
		PushId:      pushId.Bytes(),
		Code:        self.Code,
		NeedsFormat: self.NeedsFormat,
		DepositHead: self.DepositHead,
		MovedTo:     self.MovedTo,
		Arriving:    self.Arriving,
	}
	if 0 < self.RetryAfter {
		reply.RetryAfterMs = uint32(min(self.RetryAfter.Milliseconds(), int64(^uint32(0))))
		if self.RetryAfter%time.Millisecond != 0 {
			reply.RetryAfterMs += 1
		}
	}
	for _, path := range self.Paths {
		reply.Paths = append(reply.Paths, path.Proto())
	}
	if self.Quota != nil {
		quotaReply := evsQuotaRefusalReply(self.Quota)
		reply.Quota = quotaReply.GetQuota()
		if reply.RetryAfterMs == 0 {
			reply.RetryAfterMs = quotaReply.GetRetryAfterMs()
		}
	}
	return reply
}

// The refusal a codec error from the root's parse and payload checks makes: FORMAT_UNSUPPORTED with needs_format 2
// for a format-2 construct, a DROP's DROP_LIST and DROP_STATE, else INVALID (EvsRefusalCodeOf's mapping).
func EvsCheckRefusalOfCodec(err error) *EvsCheckRefusal {
	switch sidecar.EvsRefusalCodeOf(err) {
	case protocol.EvsRefusalCode_EVS_REFUSAL_FORMAT_UNSUPPORTED:
		refusal := newEvsCheckRefusal(EvsCheckReasonFormatUnsupported, "a format-2 construct")
		refusal.NeedsFormat = 2
		return refusal
	case protocol.EvsRefusalCode_EVS_REFUSAL_VERSIONING:
		// format 2's payload checks: a staged segment naming another push (EVS2-M10-06)
		return newEvsCheckRefusal(EvsCheckReasonVersioningPayload, "a staged segment of another push")
	case protocol.EvsRefusalCode_EVS_REFUSAL_DROP_LIST:
		// a DROP's lists, which EvsCheckDropPayload checks where their bytes are first whole (EVS2-M10-09)
		return newEvsCheckRefusal(EvsCheckReasonDropList, "a DROP's lists")
	case protocol.EvsRefusalCode_EVS_REFUSAL_DROP_STATE:
		// a drop's not_before_ms (plan-EVS2-small-readings#2)
		return newEvsCheckRefusal(EvsCheckReasonDropState, "a drop's not_before_ms")
	}
	return newEvsCheckRefusal(EvsCheckReasonInvalid, "the statement or payload's shape")
}

// Whether a codec refusal is one the push route records after 5a rather than answers at once: a DROP's DROP_LIST and
// DROP_STATE, which a signed statement's own bytes settle (§11.8's refuse row).
func (self *EvsCheckRefusal) recordedCodec() bool {
	return self.Reason == EvsCheckReasonDropList || self.Reason == EvsCheckReasonDropState
}

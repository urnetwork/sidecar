// What tunes the evs engine (connect/CODESTYLE.md's settings rule): every timing, count and size, each a field here
// and read where it is used. A bound the design's argument needs, such as repo/'s 5 s cache inside step 7's window,
// is a field too, its default the design's value (QD-702), and a ceiling or floor Validate holds the setting it bounds
// to, so a deployment can shorten such a setting and never stretch it, and raising the bound itself changes the
// design's argument. Format limits move here as their files are touched, the protocol's value their default; the
// rest still stand beside their codecs until QD-706's sweep, such as a batch's 256 KiB (evs_batch.go), a head's 255
// window entries (evs_window.go), a log page's 1,000 statements (log.go) and a seal lease's 120 s (push_lease.go).

package evsservice

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/urnetwork/sidecar"
)

// A settings value outside what the design allows.
var ErrEvsSettings = errors.New("evs settings invalid")

// The engine's settings. Every field is read where it is used, from one instance.
type EvsSettings struct {
	// place/'s resolution: a 404 cached 5 s, the placements a process keeps (§11.8's resolve row).
	Place *sidecar.EvsRepoPlaceSettings
	// How many times PUT /evs/v1/repos/<id> sends one create of place/ or repo/ (place.go): once, and once more
	// after a read shows an unknown outcome never landed, §11.8's write row's "404 written again with the same
	// bytes", 2. Past it the outcome stays unknown and the route answers 503. Positive.
	CreateWriteCount int
	// The drop table's, the drop job's and the dry runs' (drop_table.go; EVSB-M10-03): the routes read the table's
	// bounds and the dry runs' request bounds here.
	Drop *DropSettings

	// The storage format this instance runs as (§11.6's format row, EVS-FORMAT.md; format1_guard.go): 2, which
	// places every repo at format 2; or 1, a format-1 instance as a rolled-back binary is (FS-72), which refuses every
	// format-2 construct 409 FORMAT_UNSUPPORTED {needs_format: 2}, answers a format-2 repo's pushes 503 and writes
	// nothing to it. Validate holds it to 1 or 2; it is a fact of the binary a test stands in for, not a knob.
	InstanceFormat uint32

	// §11.8's step-4 bound on a cached repo/, 5 s: what linearization reads a repo's state through (§11.8's
	// linearizability), and the most RepoCacheTtl may be. The design's value (QD-702); positive.
	RepoCacheMaxTtl time.Duration
	// How long a repo/ read stays cached in a process: §11.8 step 4's "cached at most 5 s". At most RepoCacheMaxTtl;
	// non-positive caches nothing, every read going to the cluster.
	RepoCacheTtl time.Duration
	// How long a repo/ read showing a state its creation leaves within moments stays cached: keying, which the
	// creator's activation ends right after KF1's deliveries, and no repo/ yet, which the creator's PUT writes right
	// after place/. A request judged against either after the change would be refused for the rest of RepoCacheTtl:
	// a push right after the activation, on another process that read repo/ keying, 409 REPO_KEYING, recorded, and the
	// activation, on a process that read a reader's 404 between place/ and repo/, 404. Its default 0, so the window
	// does not occur: each request to a repo in its creation reads repo/ as it issues, a creation's few. A repo that
	// moved away stays cached no longer: once it comes back its mover's first upload may reach any process. At most
	// RepoCacheTtl; non-positive caches none of them. Whatever it is, a push records no refusal on a keying or deleted
	// repo/ the cache answered (push.go's restsOnCache).
	RepoKeyingCacheTtl time.Duration
	// The most repo/ objects one process caches; past it one is evicted. Non-positive caches none.
	RepoCacheCount int

	// The metadata clusters' XFS block size, choosing §11.13's price table: 4 KiB until §22.8's nvme run
	// decides (D-TEST-11).
	PriceBlockByteCount int64

	// The most bytes of a request body a route reads: the lb's client_max_body_size, 16 MiB (§11.3). A
	// streamed segment upload is EVSB-M2-09's and takes its own bound. Non-positive refuses every body.
	RequestBodyMaxByteCount int64
	// The padded size cap for one signed read receipt. Non-positive uses the 8 KiB default.
	ReadReceiptMaxByteCount int64
	// How long Drain waits for requests in flight. Non-positive does not wait for them.
	DrainTimeout time.Duration
	// How long Drain then waits for §11.8's step 8 of every commit those requests answered (its push sequence and
	// hints, its stored-byte delta, its head cache entry and a DROP's append) and for each hint the notifier took and
	// has not yet handed to push, such as one waiting out its repo's interval, before it returns: 10 s, far past step
	// 8's few soft-state round trips. Past it, Close ends what is left, which costs what step 8's own failures cost: a
	// hint the clients' hourly resync covers, a stored-byte delta evs.nightly's count reconciles. Non-positive does
	// not wait.
	StepEightDrainTimeout time.Duration
	// Retry-After on a 503 from a store or state that did not answer, which a retry may soon find answering: 1 s.
	// A closed gate answers its own reread interval instead (§19.11). Non-positive sends 1 s.
	UnavailableRetryAfter time.Duration
	// How often the readiness probe reads the first metadata cluster. Non-positive probes once, at start.
	StoreProbeInterval time.Duration
	// How long one probe read may take before the cluster reads as unreachable.
	StoreProbeTimeout time.Duration
	// §11.8's authorization row: a stream longer than this reads rev/ again before it goes on, 60 s.
	// Non-positive rereads at every check.
	RevocationStreamInterval time.Duration

	// §11.9's cache row: a cached head is served only within 10 min of its cache time, which evs-24 publishes, and
	// the most HeadCacheServeAge may be. The design's value (QD-702); positive.
	HeadCacheMaxServeAge time.Duration
	// §11.9's cache row: a cached head is served only within this of its cache time, 10 min. At most
	// HeadCacheMaxServeAge; non-positive serves no cached head.
	HeadCacheServeAge time.Duration
	// {evsh_<repo_id>}'s ttl, which any ref's commit extends and which only bounds memory (§11.9; evs-24's
	// ttl row): 10 min. Positive.
	HeadCacheTtl time.Duration
	// How many times RaiseFence rereads the head and tries again after a 412, a fence racing a commit. §11.8's
	// refuse row's bound for its own CAS is 8, which this follows.
	FenceRetryCount int

	// §11.8's flush row: an open batch is written once its oldest record has waited this long, 20 ms.
	// Non-positive writes each batch at once.
	BatchFlushDelay time.Duration
	// §11.8's flush row's light load: a batch is written at once when nothing is in flight on its cluster
	// and the process took fewer than this many records there in the last BatchLightLoadWindow, 50.
	// Non-positive never counts as light.
	BatchLightLoadRecordCount int
	// The window BatchLightLoadRecordCount counts over, 1 s. Positive.
	BatchLightLoadWindow time.Duration
	// §11.8's flush row: at most this many batch writes in flight per process and cluster, 2. Positive.
	BatchWriteInFlightCount int

	// The bytes of batch records a process keeps by place (§11.8's cache row), records being immutable.
	// Non-positive keeps none.
	RecordCacheByteCount int64
	// The bytes a process keeps of which paths its recent pushes change, eight a path, by which a read of one path
	// passes over the window's other pushes without their records, 4 MiB. Non-positive keeps none.
	ChangedPathsCacheByteCount int64
	// The overlay chains a process keeps (§11.7's versions row: read at the ref's creation and cached).
	// Non-positive keeps none, every creation rereading the chain's heads.
	OverlayCacheCount int

	// §11.7's stale row: a fold write's store deadline, 15 s after its head read, which the collection window's 15.3 s
	// wait counts on, and the most FoldStaleDeadline may be. The design's value (QD-702); positive.
	FoldMaxStaleDeadline time.Duration
	// §11.7's stale row: every fold write carries a store deadline this long after the fold issued the cluster read
	// of the head it relies on, 15 s, which a collection window's 15.3 s wait rests on. At most FoldMaxStaleDeadline;
	// positive.
	FoldStaleDeadline time.Duration
	// How long before that deadline a fold reads the head again rather than issue a write the store may refuse past
	// it, 1 s. At least zero and below FoldStaleDeadline.
	FoldHeadRereadMargin time.Duration
	// §11.7's when row (1): a commit leaving this many versions unfolded has its process fold the oldest
	// FoldVersionCount, off the reply path, 96. Non-positive never triggers it.
	FoldUnfoldedTriggerCount int
	// How many versions trigger (1) folds, 64. Positive.
	FoldVersionCount int
	// Trigger (1) runs at most once per ref per this, 10 s, and an idle fold that finds a fold of its ref running
	// tries again this long later. Positive.
	FoldTriggerInterval time.Duration
	// §11.7's when row (2): this long after a ref's last commit by this process, the process folds the rest, 10 min.
	// Non-positive never.
	FoldIdleDelay time.Duration
	// §11.7's collect row: a fold writes over a covered marker only 150 ms past until_ms by its clock, and the least
	// FoldCollectMargin may be. The design's value (QD-702); positive.
	FoldMinCollectMargin time.Duration
	// §11.7's collect row: a fold that read a head whose collection window is open writes over no marker the window
	// covers until this long past until_ms by its own clock, 150 ms, which keeps it 100 ms past in UTC on a clock
	// within 50 ms. At least FoldMinCollectMargin.
	FoldCollectMargin time.Duration
	// retry_after_ms of §11.7's lag row's 429 FOLD_BEHIND, 1 s. Positive.
	FoldBehindRetryAfter time.Duration
	// How many times a fold reads one entry again after a 412 or an unknown outcome before it gives the fold up, 16.
	// Positive.
	FoldEntryRetryCount int
	// The keys one LIST returns below a removed path, 1,000. Positive.
	FoldListPageCount int
	// How many refs a process keeps fold state for: its horizon, its triggers, its idle timer. Past it one idle
	// ref's is dropped, costing only a horizon raise. Non-positive keeps none.
	FoldRefStateCount int
	// The most bytes of one log page on write, read or pack lookup. Non-positive uses the format default.
	LogPageMaxByteCount int64
	// The bytes of log pages a process keeps, which never change (§11.8's Resolve row), 16 MiB. Non-positive keeps
	// none.
	LogPageCacheByteCount int64

	// §11.8 step 7: the head If-Match is issued only within 5 s of step 4's reads, the bound linearization rests on
	// (repo/ and the authorization state read at most 5 s before the commit), and the most PushStepSevenWindow may be.
	// The design's value (QD-702); positive.
	PushMaxStepSevenWindow time.Duration
	// §11.8 step 7: the head If-Match is issued only within this of step 4's reads, else steps 4 and 5 run again,
	// 5 s. At most PushMaxStepSevenWindow; positive.
	PushStepSevenWindow time.Duration
	// What a page-out at step 6 leaves step 7 of that window: its deadline is this long before the window ends, 1 s.
	// At least zero and below PushStepSevenWindow.
	PushPageOutReserve time.Duration
	// §11.8's 412 row: how many times a push reruns 5 (b-h) on a reread head and issues step 7 again before 429
	// BUSY, 8. Positive.
	PushConflictRetryCount int
	// How many times a push runs step 4 again from the cluster, after a refusal on a cached head, a passed 5 s
	// window or a stale read, before it answers 429 BUSY, 8. Positive.
	PushRerunCount int
	// §11.8's refuse row: how many times the recording CAS rereads and tries again after a 412 before the push
	// answers 503 unknown, 8. Positive.
	PushRefusalRetryCount int
	// §11.8's unknown row: rereads of the head after a step 7 whose outcome is unknown, before the push answers 503
	// unknown, 3, and the wait between them, 200 ms. Positive count; the wait at least zero.
	PushUnknownRereadCount    int
	PushUnknownRereadInterval time.Duration
	// §11.8's fence row: an attempt ends 503 unknown on a fence_ms later than its arrival less 100 ms, the margin the
	// clocks' 50 ms bound needs, and the least PushFenceMargin may be. The design's value (QD-702); positive.
	PushMinFenceMargin time.Duration
	// §11.8's fence row: an attempt reading a fence_ms later than its arrival less this ends 503 unknown, 100 ms. At
	// least PushMinFenceMargin.
	PushFenceMargin time.Duration
	// §11.8's refuse row: a refusal meeting a refusal fence younger than this, by refused_ms, answers 429 instead
	// of recording, 1 s. Positive.
	RefusalFenceInterval time.Duration
	// How long one attempt of a push may run once the client's request has arrived, its writes going on if the
	// client leaves: past it, 503 unknown. Within the lb's 30 s silence, 25 s. Positive.
	PushAttemptTimeout time.Duration
	// The body a one-part push or a seal may carry: its statement, a payload of at most 1 MiB and its receipts, or a
	// seal's part places and its slot bodies of at most 1 MiB (QD-819), 2 MiB. Positive.
	PushBodyMaxByteCount int64
	// POST .../reseed (§11.13's re-seed row; QD-725). The body one call may carry, a re-seeded push's statement with
	// its payload of at most 1 MiB or one part of a push in parts of at most 1 MiB, a seal's part places, or a slot,
	// 2 MiB, within RequestBodyMaxByteCount, since a push in parts goes one part a call (QD-836); the Signed EvsReseed a
	// call may file and reseed/<repo>/<ref> may hold, 4 KiB; how long after its RepoDelete's entry a repo is still
	// restorable and so takes its history back, §11.12's 7 d; and how many times a statement's write reads reseed/
	// again after another write came first, 4. All positive.
	ReseedBodyMaxByteCount      int64
	ReseedStatementMaxByteCount int
	// What a migrate call may file of an import, its refs with it (migrate_imported.go): 1 MiB, within
	// ReseedBodyMaxByteCount.
	ReseedImportMaxByteCount  int64
	ReseedRestoreWindow       time.Duration
	ReseedStatementRetryCount int
	// §11.13.1's epochs row: the retry_after_ms of a replayed version that waits for this store's path-epoch copy, 5 s.
	// Positive.
	ReseedCopyRetryAfter time.Duration
	// How long after such an answer the copy is queued to run, unless one is queued sooner: 1 min, so a mover that waits
	// gets it within its tries, and a copy that can't end isn't run at each of them. Not negative.
	ReseedCopyQueueWait time.Duration
	// §11.8's seal row in §11.13's reseed mode (QD-974): a re-seed's seal refuses 409 PARTS_MISSING, refusing and
	// recording nothing, a part place whose batch minute began this long before the seal's arrival, 24 h, the push
	// route's receipt figure, so the device sends those parts again. No seal can then name a part once evacuation,
	// which judges a minute only 25 h on, may have judged it, and Resolve judges a re-seeded part by the fence
	// (resolve.go). Positive and under evacuation's 25 h floor, which the argument needs.
	ReseedPartMaxAge time.Duration
	// The gen/<g> records a process keeps, which never change while their repo lives (§10's gen row). Non-positive
	// keeps none.
	GenerationCacheCount int
	// A statement's gen/<g> resolved through its repo's GroupForms (generation_resolve.go; plan-KEYS-reform-ladder
	// rule 8): the most forms of one repo its one LIST reads, 1,000, gkm's own FormMaxCount. A re-form is rare
	// (§10.8), so a repo past it is a fault, which answers 503. Positive.
	GroupFormMaxCount int
	// The most bytes of a Signed GroupForm a resolution reads: 16 KiB, gkm's StatementMaxByteCount. Positive.
	GroupFormMaxByteCount int64
	// How long a repo's form list stays kept: 5 s, gkm's own FormCacheTtl. Forms are append-only, so a list read
	// before a new form stood only fails a resolution, which answers 503 and is met again by a retry within it.
	// Non-positive keeps none, every resolution listing them.
	GroupFormCacheTtl time.Duration
	// The most repos whose form lists one process keeps: 4,096. Non-positive keeps none.
	GroupFormCacheCount int
	// §11.8's lease row: the longest seal lease a push may ask for, 120 s. At most 120 s; positive.
	LeaseMaxDuration time.Duration

	// §11.15's fan-out (owner decision 780; QD-1394): the store reads one push attempt (a one-part push, a part, a
	// seal, a re-seed or a slots delete), one read request or one GET .../refs has in flight at once, 64. Step 4's
	// round issues a read for each changed entry, window place and reuse together, and a read's first round one for
	// each path it names, so on a quiet store a part's 1,024 entries take about 16 round trips rather than one. A read
	// past it waits for a slot under its attempt's ctx (read_fanout.go). Positive.
	EntryReadConcurrency int

	// §11.9's request bounds (EVS1-M2-14): the paths one read names, 64; its ranges, 64, and their bytes in all, 32
	// MiB; and the slots, maps, log pages and push records it names, each 64. Positive.
	ReadPathMaxCount      int
	ReadRangeMaxCount     int
	ReadRangeMaxByteCount int64
	ReadObjectMaxCount    int
	// The body of a stored object one read frame carries, 1 MiB: an object past it spans frames. Positive and under
	// the frame bound.
	ReadFrameByteCount int
	// §11.9's rounds row: a segment up to this is read whole and a larger one in ReadSegmentRangeAlign-aligned
	// ranges, 256 KiB and 64 KiB. Positive.
	ReadSegmentWholeByteCount int64
	ReadSegmentRangeAlign     int64
	// How many times a read goes to a newer head from the cluster when an entry holds a version past the head it
	// read (§11.9's newest row), 2. Positive.
	ReadHeadRetryCount int
	// A read by number that the path holds no version at answers its newest version or removal below it (§11.9's
	// reply row; owner decision 380; QD-888): past what its entry and the window hold, evs reads the ref's older
	// statements through their log pages, newest first, at most this many versions below the window's first, past
	// which it answers 503, the read unfinished, rather than read a path that may hold a version there as holding
	// none. 16,384, 256 log pages: a reading (question evs-read-earlier-lives-scan-bound). Non-negative: 0 reads
	// no log page.
	ReadVersionScanCount int
	// The most bytes of path map parts, and of the parts of a tail in parts, one read request reads to follow a path by
	// number across cut-overs whose older epochs it doesn't name (§11.9's epochs row), past which it answers 503, the
	// read unfinished. 128 MiB: a search through the most parts a map has, 1,024, reads at most eleven of 8 MiB, and
	// most maps have one. Non-negative: 0 reads no map.
	ReadPathMapMaxByteCount int64
	// The searches through a cut-over's map and tail that one network's reads make at once in a process, a further one
	// waiting for one of them (read_older_epochs_slots.go). 4: at most 32 MiB of spools a network. Positive.
	ReadPathMapConcurrency int
	// The most versions between a reader's pin and the window whose statements a read looks through for the proofs
	// that they left a path alone (§11.9's reply row). A reader further behind re-pins at the head past its catch-up
	// budget (sidecar.EvsSettings.CatchUpByteCount) and checks the window's statements alone, so it is sent the
	// window's proofs alone. 2,048, 32 log pages: that many statements pass 4 MiB by their signatures. Non-negative:
	// 0 sends no proof below the window, which a reader that walks the log to its pin then refuses.
	ReadAbsenceScanCount int
	// Format 2: how long past the end of the replacing record's batch minute a replaced versionless version still
	// reads before it answers `collected` (§11.7's reads row; plan-EVS2-small-readings#5), 60 s. Positive.
	ReadCollectedAfter time.Duration
	// GET .../log's page: at most this many statements an answer, 1,000. Positive, at most 1,000.
	LogReplyStatementCount int
	// GET .../refs: the keys one LIST of head/<repo>/ returns, 1,000. Positive.
	RefsListPageCount int
	// §11.9's streams row (EVS1-M6-01): the owned streams one POST .../read {refs} names, and the most its reply's
	// frames hold, past which a stream answers more; a request serves at least one version whatever its size. The
	// format's values (sidecar.EvsFormatSettings), which the client reads too. Positive.
	ReadStreamRefMaxCount  int
	ReadStreamMaxByteCount int64
	// What the streams read's budget counts a slot object as before reading it: 512 B, a handful of 72 B wrapped
	// keys. Non-negative.
	ReadStreamSlotEstimateByteCount int64

	// §11.10's lease row (EVS1-M2-15): the token prefixes one lease request names, 16, the format's value
	// (sidecar.EvsFormatSettings.SubscriptionMaxPrefixCount), which the client's Subscribe holds its paths to as well.
	// Positive.
	LeaseMaxPrefixCount int
	// A lease's life after its last write, which a renewal repeats, 7 d; and {evsl_<repo_id>}'s own ttl, past every
	// lease's life so that a repo nobody renews leaves nothing, 8 d. Both positive, the hash's the longer.
	// {evsc_<client_id>} keeps the same two: a repo leaves its client's count a lease's life after the client's last
	// subscribe or renewal on it, and the set lives the hash's ttl after its last write
	// (plan-EVS1-subscription-caps#2).
	LeaseLife   time.Duration
	LeaseKeyTtl time.Duration
	// A lease request's body: 16 prefixes of at most 32 tokens, and the ids, 16 KiB. Positive.
	SubscriptionRequestMaxByteCount int64
	// The repo/ keys one LIST of the daily lease sweep returns, 1,000. Positive.
	LeaseSweepListPageCount int

	// §11.12's lifecycle: how many times a transition reads repo/ from the cluster again after another write came
	// first or an answer was lost, before a route answers 429 BUSY or a job fails to be retried, 8. Positive.
	RepoTransitionRetryCount int
	// The keys one LIST of a shred's delete pass or a reconciliation's walk returns, 1,000. Positive.
	ShredListPageCount int

	// §11.12's Migration: the objects one page of GET .../objects or GET /evs/v1/store/objects lists, 1,000.
	// Positive, at most ObjectListMaxCount.
	ObjectListPageCount int
	// The bytes that one page of either list reads and hashes before it ends, 256 MiB: a page of large objects would else
	// take longer than its caller waits for an answer. An object that is larger is a page of its own. Positive.
	ObjectListHashByteCount int64
	// The list and store rows' bound on one page (§11.12's Migration), 1,000: the most a page holds, whatever
	// ObjectListPageCount says. Positive.
	ObjectListMaxCount int
	// The longest key GET /evs/v1/store/object/<key> names or a store list's ?after= carries: the backends' key rule
	// (§11.8; sidecar.StorageFormatSettings.KeyMaxByteCount), 1,024 bytes. Positive.
	StoreObjectKeyMaxByteCount int
	// The bytes one object of GET /evs/v1/store/object/<key> or one listed object's hash streams through, at a time:
	// 64 KiB, inside §11.15's 4 MiB working set. Positive.
	ObjectStreamChunkByteCount int
	// GET /evs/v1/store/objects and /evs/v1/store/object/<key> are a local store's alone (11.12's store row): false
	// on the hosted store, which answers them 404 as routes it does not take; a holder's storage service sets it.
	LocalStoreRoutes bool
	// How long a store's snapshot stands with no request of the device exporting it (store_snapshot.go): 10 min.
	// Positive.
	StoreSnapshotIdleTimeout time.Duration
	// How long a shred a preservation hold stopped at its step 4 waits before it reads the holds again, when no
	// hold covering the repo names an end: 24 h. Positive.
	ShredHoldRecheckInterval time.Duration

	// §11.6's copy row (EVS1-M2-17): a path-epoch copy's operations a second on one repo, 50, and while two or more
	// sources stand, 150; the cluster's share comes from the write budget (WriteBudget.CopyOpsPerSecond). Positive.
	CopyRepoOpsPerSecond        int
	CopyRepoSourcesOpsPerSecond int
	// §11.6's copy row: a copy rereads its head at least every 5 s (§11.7's stale rule), and the most
	// CopyHeadRereadInterval may be. The design's value (QD-702); positive.
	CopyMaxHeadRereadInterval time.Duration
	// §11.6's copy row: a copy rereads its ref's head at least this often, 5 s, the stale rule's bound on what its
	// writes rely on. At most CopyMaxHeadRereadInterval; positive.
	CopyHeadRereadInterval time.Duration
	// How many times one move reads its entry again after a 412 or an unknown outcome before the job gives the run
	// up to its retry, 16. Positive.
	CopyMoveRetryCount int
	// The keys one LIST of a copy's walk returns, 1,000. Positive.
	CopyListPageCount int
	// The moves that write one copy run makes before it queues its successor, so a 1M-entry ref's copy is many runs,
	// each within its job's time: 10,000. Non-positive: no bound.
	CopyRunMoveCount int
	// The log pages a copy reads looking for its PATH_EPOCH once the window paged it out, for the tail: 16. Positive.
	CopyLogPageCount int
	// DESIGN-DETAILS 9.2.6's source rule: how far below the window a PATH_EPOCH's map source may lie, in log pages
	// counted down from the one just below it, of which its check reads the one holding the source, a cached GET
	// of at most 290 KiB: 1. Non-positive reads none, so only a source the window holds commits.
	MapSourcePageCount int
	// §11.6's commit, due and map rows and DESIGN-DETAILS 9.2.2's EvsReadPath, the format's values
	// (sidecar.EvsFormatSettings), which the client reads too: the sources a head lists at most, 3, and those a
	// batched epoch waits while, 2; how long after the first commit crossing it a batched due falls due, 24 h; how
	// old a map's parts may be when its PATH_EPOCH commits, under 24 h; and the epochs one read names a path in, 8.
	// All positive.
	PathEpochMaxSourceCount        int
	PathEpochBatchedMaxSourceCount int
	PathEpochBatchedDelay          time.Duration
	PathMapMaxAge                  time.Duration
	ReadPathMaxEpochCount          int
	// The generations one commit's crossing reads, gen/<k> by gen/<k>, 1,024: past it, 503, refusing nothing.
	// Positive.
	PathEpochMaxCrossingCount int
	// The keys one LIST of a map's parts returns, 1,000. Positive.
	PathMapListPageCount int
	// §11.6's block row, the format's values: a block only this long past due_by_ms, 10 min, for at most 2 min, and at
	// most once each 10 min. All positive.
	PathEpochBlockAfterDue    time.Duration
	PathEpochBlockMaxDuration time.Duration
	PathEpochBlockInterval    time.Duration
	// A map part request's bytes beyond the part, its hash and its framing, 1,024; and a block request's, 1,024.
	// Positive.
	PathMapRequestOverheadByteCount   int64
	PathEpochBlockRequestMaxByteCount int64

	// §11.8's 5b: a one-part push's time_ms within this of evs's clock, 10 min, and a part's and a seal's within
	// SealTimeBound, 30 min; further ahead 429 TIME_AHEAD. Both positive.
	PushTimeBound time.Duration
	SealTimeBound time.Duration
	// §11.6's slot: at most 8 KiB, which step 6's PUT and every read of one hold it to. Positive.
	SlotMaxByteCount int64
	// §11.8 step 6: a slot that exists with equal bytes under this statement's own origin is this push's only while
	// under this old, 23 h (§11.22's M2 row), as a re-uploaded segment is. Positive.
	SlotExistingMaxAge time.Duration
	// DESIGN-DETAILS 14.2.3: step 6's rounds for one new slot, each a create If-None-Match and, on a 412 or a lost
	// answer, a GET and maybe a takeover; past them the push answers 503: 4. Positive.
	SlotWriteRoundCount int
	// DESIGN-DETAILS 14.2.4's settle age, which the takeover's and evacuation's DELETE of a slot wait out: the store's
	// second, by which a DELETE naming a LastModified also takes an object stored within it (QD-624), and a second for
	// the clocks, which the design holds to 50 ms, and the least SlotSettleAge may be. The design's value (QD-702);
	// positive.
	SlotMinSettleAge time.Duration
	// DESIGN-DETAILS 14.2.4 and 14.2.5: a slot object is deleted, by a takeover or by evacuation, only once evs's clock
	// is this far past its LastModified, by a DELETE naming that LastModified, so the DELETE can take no object
	// created after it: 2 s, the store's second and a second for the clocks. At least SlotMinSettleAge.
	SlotSettleAge time.Duration
	// DESIGN-DETAILS 14.2.2: the longest slot origin a create writes or a reader takes, 190 B; a longer value reads as
	// no statement's. A format limit, so both the writer and every reader keep the protocol's value. At least the
	// longest a version-1 origin can be.
	SlotOriginMaxByteCount int
	// §11.8's Resolve row: a statement can no longer pass 5b's time checks once its time_ms is this far past, 35
	// min, the seal's 30 min bound with margin, so a pending record whose ref's fence_ms is later is dead. Past both
	// PushTimeBound and SealTimeBound.
	ResolveStatementLife time.Duration
	// gen/<g>'s bound: a Signed GenRotate with its GenLink and leaf wrap, 16 KiB, past §10.6's ~3.8 KB and ~5.0 KB with
	// a drop key under the identity key's double signature (owner decision 821). Positive.
	GenerationRecordMaxByteCount int64
	// §11.12's push row: how many times an ERASE's slot rewrite reads and writes one slot again after a 412 or a lost
	// answer before it leaves the slot to the reconciler, 8. Non-negative.
	SlotRewriteRetryCount int
	// How long after an ERASE whose rewrites could not finish taskworker's evs.erasure_finish runs for its repo, 1
	// min; the client's retry finishes them too. Positive.
	ErasureFinishDelay time.Duration
	// §11.12's push row for a completion ERASE (QD-1137): how many ERASEs of the erasure ref step 4 reads back from
	// the head to find the newest ERASE naming each key a completion names, 1,024. A key no ERASE among them named
	// answers NOTHING_TO_ERASE, so an honest completion, which names a key of its erasure's newest key-destroying
	// ERASE, is found long before it. Positive.
	CompletionLookbackCount int
}

// The design's values, and 4 KiB blocks until the nvme run.
func DefaultEvsSettings() *EvsSettings {
	return &EvsSettings{
		Place:                       sidecar.DefaultEvsRepoPlaceSettings(),
		CreateWriteCount:            2,
		Drop:                        DefaultDropSettings(),
		InstanceFormat:              sidecar.EvsRepoFormat2,
		RepoCacheMaxTtl:             5 * time.Second,
		RepoCacheTtl:                5 * time.Second,
		RepoKeyingCacheTtl:          0,
		RepoCacheCount:              100 * 1000,
		PriceBlockByteCount:         4 * 1024,
		RequestBodyMaxByteCount:     16 * 1024 * 1024,
		ReadReceiptMaxByteCount:     8 * 1024,
		DrainTimeout:                30 * time.Second,
		StepEightDrainTimeout:       10 * time.Second,
		UnavailableRetryAfter:       time.Second,
		StoreProbeInterval:          5 * time.Second,
		StoreProbeTimeout:           2 * time.Second,
		RevocationStreamInterval:    60 * time.Second,
		HeadCacheMaxServeAge:        10 * time.Minute,
		HeadCacheServeAge:           10 * time.Minute,
		HeadCacheTtl:                10 * time.Minute,
		FenceRetryCount:             8,
		BatchFlushDelay:             20 * time.Millisecond,
		BatchLightLoadRecordCount:   50,
		BatchLightLoadWindow:        time.Second,
		BatchWriteInFlightCount:     2,
		RecordCacheByteCount:        64 * 1024 * 1024,
		ChangedPathsCacheByteCount:  4 * 1024 * 1024,
		OverlayCacheCount:           100 * 1000,
		FoldMaxStaleDeadline:        15 * time.Second,
		FoldStaleDeadline:           15 * time.Second,
		FoldHeadRereadMargin:        time.Second,
		FoldUnfoldedTriggerCount:    96,
		FoldVersionCount:            64,
		FoldTriggerInterval:         10 * time.Second,
		FoldIdleDelay:               10 * time.Minute,
		FoldMinCollectMargin:        150 * time.Millisecond,
		FoldCollectMargin:           150 * time.Millisecond,
		FoldBehindRetryAfter:        time.Second,
		FoldEntryRetryCount:         16,
		FoldListPageCount:           1000,
		FoldRefStateCount:           100 * 1000,
		LogPageMaxByteCount:         sidecar.DefaultEvsFormatSettings().LogPageMaxByteCount,
		LogPageCacheByteCount:       16 * 1024 * 1024,
		PushMaxStepSevenWindow:      5 * time.Second,
		PushStepSevenWindow:         5 * time.Second,
		PushPageOutReserve:          time.Second,
		PushConflictRetryCount:      8,
		PushRerunCount:              8,
		PushRefusalRetryCount:       8,
		PushUnknownRereadCount:      3,
		PushUnknownRereadInterval:   200 * time.Millisecond,
		PushMinFenceMargin:          100 * time.Millisecond,
		PushFenceMargin:             100 * time.Millisecond,
		RefusalFenceInterval:        time.Second,
		PushAttemptTimeout:          25 * time.Second,
		PushBodyMaxByteCount:        2 * 1024 * 1024,
		ReseedBodyMaxByteCount:      2 * 1024 * 1024,
		ReseedStatementMaxByteCount: sidecar.DefaultEvsFormatSettings().ReseedStatementMaxByteCount,
		ReseedImportMaxByteCount:    1024 * 1024,
		ReseedRestoreWindow:         7 * 24 * time.Hour,
		ReseedStatementRetryCount:   4,
		ReseedCopyRetryAfter:        5 * time.Second,
		ReseedCopyQueueWait:         1 * time.Minute,
		ReseedPartMaxAge:            24 * time.Hour,
		GenerationCacheCount:        100 * 1000,
		GroupFormMaxCount:           1000,
		GroupFormMaxByteCount:       16 * 1024,
		GroupFormCacheTtl:           5 * time.Second,
		GroupFormCacheCount:         4096,
		LeaseMaxDuration:            evsLeaseMaxDuration,

		EntryReadConcurrency: 64,

		ReadPathMaxCount:                64,
		ReadRangeMaxCount:               64,
		ReadRangeMaxByteCount:           32 * 1024 * 1024,
		ReadObjectMaxCount:              64,
		ReadFrameByteCount:              1024 * 1024,
		ReadSegmentWholeByteCount:       256 * 1024,
		ReadSegmentRangeAlign:           64 * 1024,
		ReadHeadRetryCount:              2,
		ReadVersionScanCount:            16 * 1024,
		ReadPathMapMaxByteCount:         128 * 1024 * 1024,
		ReadPathMapConcurrency:          4,
		ReadAbsenceScanCount:            2 * 1024,
		ReadCollectedAfter:              60 * time.Second,
		LogReplyStatementCount:          sidecar.DefaultEvsFormatSettings().LogReplyMaxStatementCount,
		RefsListPageCount:               1000,
		ReadStreamRefMaxCount:           sidecar.DefaultEvsFormatSettings().ReadStreamMaxRefCount,
		ReadStreamMaxByteCount:          sidecar.DefaultEvsFormatSettings().ReadStreamMaxByteCount,
		ReadStreamSlotEstimateByteCount: 512,

		LeaseMaxPrefixCount:             sidecar.DefaultEvsFormatSettings().SubscriptionMaxPrefixCount,
		LeaseLife:                       7 * 24 * time.Hour,
		LeaseKeyTtl:                     8 * 24 * time.Hour,
		SubscriptionRequestMaxByteCount: 16 * 1024,
		LeaseSweepListPageCount:         1000,

		RepoTransitionRetryCount: 8,
		ShredListPageCount:       1000,

		ObjectListPageCount:        1000,
		ObjectListHashByteCount:    256 << 20,
		ObjectListMaxCount:         1000,
		StoreObjectKeyMaxByteCount: sidecar.DefaultStorageFormatSettings().KeyMaxByteCount,
		StoreSnapshotIdleTimeout:   10 * time.Minute,
		ObjectStreamChunkByteCount: 64 * 1024,
		ShredHoldRecheckInterval:   24 * time.Hour,

		CopyRepoOpsPerSecond:        50,
		CopyRepoSourcesOpsPerSecond: 150,
		CopyMaxHeadRereadInterval:   5 * time.Second,
		CopyHeadRereadInterval:      5 * time.Second,
		CopyMoveRetryCount:          16,
		CopyListPageCount:           1000,
		CopyRunMoveCount:            10 * 1000,
		CopyLogPageCount:            16,
		MapSourcePageCount:          1,

		PathEpochMaxSourceCount:           sidecar.DefaultEvsFormatSettings().PathEpochMaxSourceCount,
		PathEpochBatchedMaxSourceCount:    sidecar.DefaultEvsFormatSettings().PathEpochBatchedMaxSourceCount,
		PathEpochBatchedDelay:             sidecar.DefaultEvsFormatSettings().PathEpochBatchedDelay,
		PathMapMaxAge:                     sidecar.DefaultEvsFormatSettings().PathMapMaxAge,
		ReadPathMaxEpochCount:             sidecar.DefaultEvsFormatSettings().ReadPathMaxEpochCount,
		PathEpochMaxCrossingCount:         1024,
		PathMapListPageCount:              1000,
		PathEpochBlockAfterDue:            sidecar.DefaultEvsFormatSettings().PathEpochBlockAfterDue,
		PathEpochBlockMaxDuration:         sidecar.DefaultEvsFormatSettings().PathEpochBlockMaxDuration,
		PathEpochBlockInterval:            sidecar.DefaultEvsFormatSettings().PathEpochBlockInterval,
		PathMapRequestOverheadByteCount:   1024,
		PathEpochBlockRequestMaxByteCount: 1024,

		PushTimeBound:                10 * time.Minute,
		SealTimeBound:                30 * time.Minute,
		SlotMaxByteCount:             8 * 1024,
		SlotExistingMaxAge:           23 * time.Hour,
		SlotWriteRoundCount:          4,
		SlotMinSettleAge:             sidecar.BlobUnmodifiedSlack + time.Second,
		SlotSettleAge:                2 * time.Second,
		SlotOriginMaxByteCount:       190,
		ResolveStatementLife:         35 * time.Minute,
		GenerationRecordMaxByteCount: 16 * 1024,
		SlotRewriteRetryCount:        8,
		ErasureFinishDelay:           time.Minute,
		CompletionLookbackCount:      1024,
	}
}

// The configured log page bound, with room to detect an extra byte on a read.
func (self *EvsSettings) logPageMaxByteCount() int64 {
	if 0 < self.LogPageMaxByteCount {
		return min(self.LogPageMaxByteCount, math.MaxInt64-1)
	}
	return sidecar.DefaultEvsFormatSettings().LogPageMaxByteCount
}

// The configured padded receipt limit, or its format default.
func (self *EvsSettings) readReceiptMaxByteCount() int64 {
	if 0 < self.ReadReceiptMaxByteCount {
		return self.ReadReceiptMaxByteCount
	}
	return DefaultEvsSettings().ReadReceiptMaxByteCount
}

// The ceilings and floors the design's arguments rest on, and the fields that must be positive.
func (self *EvsSettings) Validate() error {
	if self.RepoCacheMaxTtl <= 0 || self.HeadCacheMaxServeAge <= 0 || self.FoldMaxStaleDeadline <= 0 || self.FoldMinCollectMargin <= 0 ||
		self.PushMaxStepSevenWindow <= 0 || self.PushMinFenceMargin <= 0 || self.CopyMaxHeadRereadInterval <= 0 || self.SlotMinSettleAge <= 0 {
		return fmt.Errorf("%w: a ceiling or floor of the design's arguments not positive", ErrEvsSettings)
	}
	if self.Place == nil {
		return fmt.Errorf("%w: no place settings", ErrEvsSettings)
	}
	if self.Drop == nil {
		return fmt.Errorf("%w: no drop settings", ErrEvsSettings)
	}
	if err := self.Drop.Validate(); err != nil {
		return err
	}
	if self.PushTimeBound <= 0 || self.SealTimeBound <= 0 || self.SlotMaxByteCount <= 0 || self.SlotExistingMaxAge <= 0 || self.GenerationRecordMaxByteCount <= 0 {
		return fmt.Errorf("%w: a push's time bound, a slot's bound or age, or gen/<g>'s bound not positive", ErrEvsSettings)
	}
	if self.GroupFormMaxCount <= 0 || self.GroupFormMaxByteCount <= 0 {
		return fmt.Errorf("%w: the GroupForms a resolution reads, or a form's bound, not positive", ErrEvsSettings)
	}
	if self.SlotRewriteRetryCount < 0 || self.ErasureFinishDelay <= 0 || self.CompletionLookbackCount <= 0 {
		return fmt.Errorf("%w: a slot rewrite's retries negative, or the erasure reconciler's delay or a completion's lookback not positive", ErrEvsSettings)
	}
	if self.SlotWriteRoundCount <= 0 {
		return fmt.Errorf("%w: step 6's slot rounds not positive", ErrEvsSettings)
	}
	if self.SlotSettleAge < self.SlotMinSettleAge {
		return fmt.Errorf("%w: a slot's settle age %s, below DESIGN-DETAILS 14.2.4's %s", ErrEvsSettings, self.SlotSettleAge, self.SlotMinSettleAge)
	}
	if longest := evsSlotOriginLongestByteCount(); self.SlotOriginMaxByteCount < longest {
		return fmt.Errorf("%w: a slot origin bound of %d B, below the %d B a version-1 origin can take", ErrEvsSettings, self.SlotOriginMaxByteCount, longest)
	}
	if self.ResolveStatementLife <= self.SealTimeBound || self.ResolveStatementLife <= self.PushTimeBound {
		return fmt.Errorf("%w: Resolve's statement life %s, not past the time checks' %s and %s", ErrEvsSettings, self.ResolveStatementLife, self.PushTimeBound, self.SealTimeBound)
	}
	if self.InstanceFormat != sidecar.EvsRepoFormat1 && self.InstanceFormat != sidecar.EvsRepoFormat2 {
		return fmt.Errorf("%w: instance format %d is neither 1 nor 2", ErrEvsSettings, self.InstanceFormat)
	}
	if self.RepoCacheMaxTtl < self.RepoCacheTtl {
		return fmt.Errorf("%w: repo/ cached %s, past step 4's %s", ErrEvsSettings, self.RepoCacheTtl, self.RepoCacheMaxTtl)
	}
	if self.RepoCacheTtl < self.RepoKeyingCacheTtl {
		return fmt.Errorf("%w: a keying repo/ cached %s, past RepoCacheTtl's %s", ErrEvsSettings, self.RepoKeyingCacheTtl, self.RepoCacheTtl)
	}
	if self.Place.NotFoundTtl < 0 {
		return fmt.Errorf("%w: a negative place/ 404 ttl", ErrEvsSettings)
	}
	if self.CreateWriteCount <= 0 {
		return fmt.Errorf("%w: a create of place/ or repo/ sent %d times, not positive", ErrEvsSettings, self.CreateWriteCount)
	}
	if self.HeadCacheMaxServeAge < self.HeadCacheServeAge {
		return fmt.Errorf("%w: a cached head served %s, past §11.9's %s", ErrEvsSettings, self.HeadCacheServeAge, self.HeadCacheMaxServeAge)
	}
	if self.HeadCacheTtl <= 0 || self.BatchLightLoadWindow <= 0 || self.BatchWriteInFlightCount <= 0 {
		return fmt.Errorf("%w: a head cache ttl, light-load window and batch write count must be positive", ErrEvsSettings)
	}
	if self.StoreProbeTimeout <= 0 {
		return fmt.Errorf("%w: a store probe timeout must be positive", ErrEvsSettings)
	}
	if self.FenceRetryCount < 0 {
		return fmt.Errorf("%w: a negative fence retry count", ErrEvsSettings)
	}
	if _, err := DefaultPriceTable(self.PriceBlockByteCount); err != nil {
		return fmt.Errorf("%w: %v", ErrEvsSettings, err)
	}
	if self.FoldStaleDeadline <= 0 || self.FoldMaxStaleDeadline < self.FoldStaleDeadline {
		return fmt.Errorf("%w: a fold write's deadline %s, outside (0, %s]", ErrEvsSettings, self.FoldStaleDeadline, self.FoldMaxStaleDeadline)
	}
	if self.FoldHeadRereadMargin < 0 || self.FoldStaleDeadline <= self.FoldHeadRereadMargin {
		return fmt.Errorf("%w: a fold's reread margin %s against its deadline %s", ErrEvsSettings, self.FoldHeadRereadMargin, self.FoldStaleDeadline)
	}
	if self.FoldCollectMargin < self.FoldMinCollectMargin {
		return fmt.Errorf("%w: a fold's collection margin %s, below §11.7's %s", ErrEvsSettings, self.FoldCollectMargin, self.FoldMinCollectMargin)
	}
	if self.FoldVersionCount <= 0 || self.FoldTriggerInterval <= 0 || self.FoldBehindRetryAfter <= 0 ||
		self.FoldEntryRetryCount <= 0 || self.FoldListPageCount <= 0 {
		return fmt.Errorf("%w: a fold's version count, trigger interval, retry after, retry count and list page must be positive", ErrEvsSettings)
	}
	if self.PushStepSevenWindow <= 0 || self.PushMaxStepSevenWindow < self.PushStepSevenWindow {
		return fmt.Errorf("%w: step 7's window %s, outside (0, %s]", ErrEvsSettings, self.PushStepSevenWindow, self.PushMaxStepSevenWindow)
	}
	if self.PushPageOutReserve < 0 || self.PushStepSevenWindow <= self.PushPageOutReserve {
		return fmt.Errorf("%w: a page-out's reserve %s against step 7's window %s", ErrEvsSettings, self.PushPageOutReserve, self.PushStepSevenWindow)
	}
	if self.PushFenceMargin < self.PushMinFenceMargin {
		return fmt.Errorf("%w: a fence margin %s, below §11.8's %s", ErrEvsSettings, self.PushFenceMargin, self.PushMinFenceMargin)
	}
	if self.PushConflictRetryCount <= 0 || self.PushRerunCount <= 0 || self.PushRefusalRetryCount <= 0 ||
		self.PushUnknownRereadCount <= 0 || self.PushUnknownRereadInterval < 0 || self.RefusalFenceInterval <= 0 ||
		self.PushAttemptTimeout <= 0 || self.PushBodyMaxByteCount <= 0 {
		return fmt.Errorf("%w: a push's retry counts, reread count, refusal fence interval, attempt timeout and body bound must be positive", ErrEvsSettings)
	}
	if self.ReseedImportMaxByteCount <= 0 || self.ReseedBodyMaxByteCount <= self.ReseedImportMaxByteCount {
		return fmt.Errorf("%w: an import's bound must be positive and within a re-seed body's", ErrEvsSettings)
	}
	if self.ReseedBodyMaxByteCount <= 0 || self.ReseedStatementMaxByteCount <= 0 ||
		self.ReseedRestoreWindow <= 0 || self.ReseedStatementRetryCount <= 0 || self.ReseedPartMaxAge <= 0 || self.ReseedCopyRetryAfter <= 0 || self.ReseedCopyQueueWait < 0 {
		return fmt.Errorf("%w: a re-seed's body bound, statement bound, restore window, retry count, part age and wait for a copy must be positive", ErrEvsSettings)
	}
	if evsEvacuateMinMinuteAge <= self.ReseedPartMaxAge {
		// a seal could then name a part evacuation may already have judged dead (QD-974)
		return fmt.Errorf("%w: a re-seeded part taken %s old by its seal, not under evacuation's %s", ErrEvsSettings, self.ReseedPartMaxAge, evsEvacuateMinMinuteAge)
	}
	if self.LeaseMaxDuration <= 0 || evsLeaseMaxDuration < self.LeaseMaxDuration {
		return fmt.Errorf("%w: a lease bound %s, outside (0, %s]", ErrEvsSettings, self.LeaseMaxDuration, evsLeaseMaxDuration)
	}
	if self.EntryReadConcurrency <= 0 {
		return fmt.Errorf("%w: an attempt's store reads in flight, %d, not positive", ErrEvsSettings, self.EntryReadConcurrency)
	}
	if self.ReadPathMaxCount <= 0 || self.ReadRangeMaxCount <= 0 || self.ReadRangeMaxByteCount <= 0 || self.ReadObjectMaxCount <= 0 ||
		self.ReadSegmentWholeByteCount <= 0 || self.ReadSegmentRangeAlign <= 0 || self.ReadHeadRetryCount <= 0 || self.ReadCollectedAfter <= 0 || self.RefsListPageCount <= 0 {
		return fmt.Errorf("%w: a read's bounds, segment sizes, head retries and refs page must be positive", ErrEvsSettings)
	}
	if self.ReadVersionScanCount < 0 {
		return fmt.Errorf("%w: a read by number's scan of %d versions", ErrEvsSettings, self.ReadVersionScanCount)
	}
	if self.ReadPathMapMaxByteCount < 0 {
		return fmt.Errorf("%w: a read by number's path maps of %d bytes", ErrEvsSettings, self.ReadPathMapMaxByteCount)
	}
	if self.ReadPathMapConcurrency <= 0 {
		return fmt.Errorf("%w: a network's searches of path maps at once, %d, not positive", ErrEvsSettings, self.ReadPathMapConcurrency)
	}
	if self.ReadAbsenceScanCount < 0 {
		return fmt.Errorf("%w: a look for absences through %d versions", ErrEvsSettings, self.ReadAbsenceScanCount)
	}
	if frameMax := sidecar.DefaultEvsFormatSettings().ReadFrameMaxByteCount; self.ReadFrameByteCount <= 0 || frameMax <= self.ReadFrameByteCount {
		return fmt.Errorf("%w: a read frame's body %d, outside (0, %d)", ErrEvsSettings, self.ReadFrameByteCount, frameMax)
	}
	if limit := sidecar.DefaultEvsFormatSettings().LogReplyMaxStatementCount; self.LogReplyStatementCount <= 0 || limit < self.LogReplyStatementCount {
		return fmt.Errorf("%w: a log page of %d statements, outside (0, %d]", ErrEvsSettings, self.LogReplyStatementCount, limit)
	}
	if self.LeaseMaxPrefixCount <= 0 || self.LeaseLife <= 0 || self.SubscriptionRequestMaxByteCount <= 0 || self.LeaseSweepListPageCount <= 0 {
		return fmt.Errorf("%w: a lease request's prefixes and body, a lease's life and the sweep's list page must be positive", ErrEvsSettings)
	}
	if self.LeaseKeyTtl <= self.LeaseLife {
		return fmt.Errorf("%w: leases kept %s in a hash that lives %s", ErrEvsSettings, self.LeaseLife, self.LeaseKeyTtl)
	}
	if self.ObjectListMaxCount <= 0 || self.ObjectListPageCount <= 0 || self.ObjectListMaxCount < self.ObjectListPageCount ||
		self.ObjectListHashByteCount <= 0 || self.ObjectStreamChunkByteCount <= 0 || self.StoreObjectKeyMaxByteCount <= 0 || self.StoreSnapshotIdleTimeout <= 0 {
		return fmt.Errorf("%w: an object list's page outside (0, %d], or its bytes, a stream chunk, a store key bound or a snapshot's life not positive", ErrEvsSettings, self.ObjectListMaxCount)
	}
	if self.RepoTransitionRetryCount <= 0 || self.ShredListPageCount <= 0 || self.ShredHoldRecheckInterval <= 0 {
		return fmt.Errorf("%w: a transition's retry count, a shred's list page and its hold recheck must be positive", ErrEvsSettings)
	}
	if self.CopyRepoOpsPerSecond <= 0 || self.CopyRepoSourcesOpsPerSecond <= 0 || self.CopyMoveRetryCount <= 0 ||
		self.CopyListPageCount <= 0 || self.CopyLogPageCount <= 0 {
		return fmt.Errorf("%w: a copy's rates, retry count and list page must be positive", ErrEvsSettings)
	}
	if self.CopyHeadRereadInterval <= 0 || self.CopyMaxHeadRereadInterval < self.CopyHeadRereadInterval {
		return fmt.Errorf("%w: a copy's head reread %s, outside (0, %s]", ErrEvsSettings, self.CopyHeadRereadInterval, self.CopyMaxHeadRereadInterval)
	}
	if self.PathEpochMaxSourceCount <= 0 || self.PathEpochBatchedMaxSourceCount <= 0 || self.PathEpochBatchedDelay <= 0 ||
		self.PathMapMaxAge <= 0 || self.ReadPathMaxEpochCount <= 0 || self.PathEpochMaxCrossingCount <= 0 || self.PathMapListPageCount <= 0 {
		return fmt.Errorf("%w: a path epoch's sources, batched delay, map age, read epochs, crossing or map list page not positive", ErrEvsSettings)
	}
	if self.PathEpochBlockAfterDue <= 0 || self.PathEpochBlockMaxDuration <= 0 || self.PathEpochBlockInterval <= 0 ||
		self.PathMapRequestOverheadByteCount <= 0 || self.PathEpochBlockRequestMaxByteCount <= 0 {
		return fmt.Errorf("%w: a block's bounds or a map or block request's bytes not positive", ErrEvsSettings)
	}
	return nil
}

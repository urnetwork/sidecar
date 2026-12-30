// The client's evs settings (§11.9, §11.11, §11.15), SidecarSettings.Evs: what an EvsClient, its verifying reader and
// its local tier read. DefaultEvsSettings is the only source of a default (connect/CODESTYLE.md:144): the desktop
// daemon's, which ApplyMobileEvsSettings adjusts for a phone and ApplyWorkerEvsSettings for a browser Worker rather
// than keeping a second copy, and which the phone and js legs return adjusted (sidecarSettingsLeg; owner decision 815).
// Format values every reader applies alike stay constants beside their formats: the 64 repo scopes a token carries
// (sidecarExchangeMaxRepoScopeCount), a chain's 17 records (EvsChainMaxRecordCount) and git's 2.34 floor
// (evsLocalGitMinVersion).
//
// Every number must be positive: SidecarSettings.validate's walk refuses anything else.
//
// On every leg.

package sidecar

import (
	"time"
)

// The query and reply headers of the bounded migration ref inventory on GET .../refs.
const (
	EvsMigrationRefsAfterParameter = "refs_after"
	EvsMigrationRefsNextHeader     = "Evs-Refs-Next"
	EvsMigrationRefsEnd            = "end"
	// The largest requested number of physical heads in one inventory page.
	EvsMigrationRefsPageMaxCount = 128
)

// The reply header of GET .../refs while the host's reseed gate is on (§19.10): devices send back what a loss cost it, so
// a ref or a version another device holds may be missing from the listing. A host leaves it out otherwise.
const (
	EvsRefsReseedHeader = "Evs-Refs-Reseed"
	EvsRefsReseedOn     = "on"
)

// The snapshot a store's holder keeps for a device that exports the store (§11.12's store row; D-EVS-79): the query
// parameter of GET /evs/v1/store/objects and /evs/v1/store/object/<key>, EvsStoreSnapshotNew to take one and then its id,
// and the reply headers that name it and when it was taken, in ms since the epoch.
const (
	EvsStoreSnapshotParameter = "snapshot"
	EvsStoreSnapshotNew       = "new"
	// ?snapshot=<id>&check=<key>: the object's own line, once the holder has read it whole; damaged where its disk doesn't give it
	EvsStoreCheckParameter     = "check"
	EvsStoreSnapshotHeader     = "Evs-Store-Snapshot"
	EvsStoreSnapshotTimeHeader = "Evs-Store-Snapshot-Time"
)

// What an EvsClient reads.
type EvsSettings struct {
	// The longest one call to evs takes, its body streamed: 55 s, the lb's 60 s idle bound less a margin, since a
	// read reply streams up to 32 MiB of ranges (§11.9) and the push sender's own deadline is its caller's.
	RequestTimeout time.Duration
	// How many times a read retries a 429 or a 503 that refuses nothing, evs's or the token exchange's, each after its
	// retry_after_ms: 3. A push's retries are the push sender's (§11.8's retry id row), never this.
	ReadRetryCount int
	// How many times a read is asked for again whose answer another device's store began and did not end, as where that
	// device restarted: 1, since each such end may have taken the link's whole silence, 45 s.
	HolderReadRetryCount int
	// The longest retry_after_ms a read waits out before giving up with the refusal: 30 s.
	ReadRetryMaxWait time.Duration
	// The wait before a retry when evs names none: 1 s.
	ReadRetryWait time.Duration
	// What a cut answer must bring of the ranges a read asked for to count as no failed try, and the least one request
	// then asks for (evs_read_resume.go): 64 KiB, the block evs sends ranges in. Positive.
	ReadResumeByteCount int64
	// The most one buffered reply may hold, 4 MiB. Read frames and log pages stream separately.
	ReplyMaxByteCount int64
	// Wire limit for a streamed GET .../log answer, 5 MiB. At 1,000 statements of 4,334 B with the widest
	// version numbers a page takes 4,351,011 B. The catch-up allowance below applies as each statement arrives.
	LogReplyMaxByteCount int64
	// Ask for 128 statements at a time so even the widest answer fits in 544 KiB. A peer ignoring the
	// optional limit can still send the full 1,000. Positive and capped at the protocol maximum.
	LogRequestStatementCount int
	// The most signed statement and proof bytes fetched to catch up from a pin (§11.9), 4 MiB. Further
	// behind, the reader re-pins at the head and marks the gap. Framing, the retained slice across pages
	// and the verifier's decoded objects make the operation's live memory a separate measure.
	CatchUpByteCount int64
	// How many heads that do not extend a ref's pin raise head_alarm (fork) while the pin stands where it is, each once
	// (evs_fork_alarms.go): 16, so a store that answers another head at every read cannot bury the alarm in alarms.
	// Non-positive bounds nothing.
	HeadForkAlarmCount int
	// The per-path read records a head reader keeps for one network, least recently used out
	// (g0-recheck-0-head-reader-read-paths#1): 65,536 (DESIGN-COMPUTE §53.7).
	HeadReadRecordCount int
	// The in-memory bytes the blobs of one operation share, a read's, a plan's, a push's or an export's (BlobBudget;
	// owner decision 814), a delta base's among them: 1 MiB (§11.7). Past it a blob goes to the sealed local store, so
	// a whole path streams within R-EVS-14's 4 MiB on phones.
	DeltaBaseMemoryByteCount int64
	// The parts of a sealed push one read asks for at once, as a replaying reader takes its record (evs_push_record.go):
	// 64, the most one read names (§11.9's request row). Non-positive reads a part a round.
	PushPartReadCount int
	// The most versions one History walks: 1,000, a page of the log's.
	HistoryVersionCount int
	// The most keys one ERASE names of a path whose versions' keys go in portions (evs_erase_versions.go): 256. evs reads
	// and rewrites each slot it names before it answers, within its attempt's 25 s. Non-positive takes one.
	ErasePortionKeyCount int
	// Versions requested per page of a merged history's proof (§11.13.1): 128, keeping a page of double-signed
	// statements inside MovedFoldReplyByteCount.
	MovedFoldPageCount int
	// The reply bound for one page of a moved history's proof, up to 640 KiB to leave room to decode it under §11.15.
	MovedFoldReplyByteCount int64
	// The most chains a merged ref's boundary proof keeps in memory, C_0 and the boundary's own beside them: 1,024,
	// under 64 KiB for any history, a longer one keeping them further apart.
	MovedVouchChainCount int
	// Physical heads per migration inventory page, up to the route maximum of 128.
	MigrationRefPageCount int
	// The most paths that a replay of git-mode refs keeps in memory while refs wait for each other in a ring, 1,048,576,
	// under 64 MiB; past it a ring is judged without them (evs_replay_order.go).
	ReplayOrderMaxPathCount int
	// The most paths whose entry versions a re-seed of git-mode refs keeps in memory, 262,144, under 48 MiB; past it
	// they go to sealed scratch files (evs_replay_order_paths.go). Below 1 is 1.
	ReplayOrderMaxEntryCount int
	// The trees a replay's tree builder keeps decoded, least recently used out: 64 MiB (DESIGN-DETAILS 8.2.2's
	// settings), which with the sink's pending chunk and one commit's changes is all a replay holds in memory.
	TreeCacheByteCount int64
	// The objects a replay's pack sink writes between two packs: 64 MiB (8.2.2), each pack then indexed into the bare
	// repository; export writes loose objects and has no chunk.
	ObjectSinkChunkByteCount int64
	// The first-parent ancestors of a new branch's tip searched for an overlay's base: 10,000 (DESIGN-DETAILS 8.2.4).
	OverlayBaseSearchCount int
	// The parts at which an import cuts a push: 512, the bound being 1,024 (DESIGN-DETAILS 8.2.6).
	ImportPushPartCount int
	// The sealed content at which an import cuts a push: 32 GiB.
	ImportPushByteCount int64
	// The time past which an import cuts a push whose parts would take longer to post at the rate measured: 10 min.
	ImportPostTime time.Duration
	// The sealed metadata an import assumes a commit takes before it is built: 1 KiB.
	ImportCommitEstimate int64
	// The parts past which one first-parent step is too large for one push, which the import then splits through
	// helper refs (QD-604): 960, the bound being 1,024.
	ImportStepPartCount int
	// The time past which a step whose parts would take longer to post is too large for one push: 20 min, a
	// statement's bound being 30.
	ImportStepPostTime time.Duration
	// The time past which a step whose content would take longer to upload is too large for one push: 18 h, a receipt
	// serving 22.
	ImportStepUploadTime time.Duration
	// The helper refs one import may make: 64 (QD-604).
	ImportHelperCount int
	// How deep one helper ref may nest inside another: 8 (QD-604).
	ImportHelperDepth int
	// The most of a segment a read fetches whole: 256 KiB (§11.9's rounds row); a larger one is read by
	// 64 KiB-aligned ranges.
	SegmentWholeByteCount int64
	// The most one system git command of the local tier runs: 5 min, past the receive hook's 3 min (§11.11).
	GitCommandTimeout time.Duration
	// Whether the system git reads only repositories on this computer: false. True where what this process starts leaves
	// outside the person's VPN (InAppDaemonArgs.ProgramsLeaveVpn). What a partial clone left out is then not fetched from
	// its remote, and the command fails as it does without a network.
	GitLocalOnly bool
	// How much longer than GitCommandTimeout a lock of a ref stands before it is one that a stopped git left and is
	// removed: 1 min (DESIGN-DETAILS 8.5's stuck lock row).
	GitLockMargin time.Duration
	// The longest a local fetch, or the writing of a bundle, may go without a word of its progress: 1 h. A mount's fetch
	// starts at GitCommandTimeout, which doubles each time one ends at it.
	GitFetchSilentMaxTimeout time.Duration
	// The longest one that says that it moves may run: 7 days, more than any repository takes, so a disk or a program that
	// gives a byte now and then holds none open for good.
	GitMovingMaxTimeout time.Duration
	// How long one pass of the store join waits for the branches of a store left to be fetched: 10 s. They go on coming
	// beside it, and a later pass takes them.
	GitLeftPassTimeout time.Duration
	// What is kept of the end of a git command's error output: 64 KiB, its progress being as long as its work.
	GitErrorByteCount int
	// How long a per-ref daemon lock waits before it gives up: 3 min, the hook's own bound (§11.11's journal row).
	RefLockTimeout time.Duration

	// How long a git session that names its repo by the config's name waits until this device holds the config, which a
	// daemon that has just started is still opening, and how often it looks: 20 s, as long as ur mount waits for the
	// same, and 100 ms.
	GitNamesWaitTimeout  time.Duration
	GitNamesPollInterval time.Duration

	// DESIGN-DETAILS 8.2.2's receive and sync settings (evs_local_receive.go, evs_local_sync.go). The time an update
	// may spend waiting on evs to take what it refused for now (429, PATH_EPOCH_DUE, a lease), and on
	// P_r, before git hears `ng <ref> busy` or `remote outcome pending`: 3 min, the hook's own bound.
	ReceiveWaitTimeout time.Duration
	// The largest blob a new commit a git push brings may hold, which pre-receive refuses past it (DESIGN-DETAILS
	// 8.2.8's pre-receive row), and the largest content an evs_write at a git-mode tip takes (evs_local_write.go):
	// EvsFileMaxByteCount, §11.19's file bound, 2 GiB. Positive.
	ReceiveBlobMaxByteCount int64
	// The time an update may spend building, uploading and posting before git hears `ng <ref> too slow`: 30 min, a
	// statement's own bound for a push in parts.
	ReceivePublishTimeout time.Duration
	// Updates of one git push published at once: 4.
	ReceiveRefCount int
	// An owned ref's first push after a local update: 250 ms (§11.11's owned row).
	QueueFirstDelay time.Duration
	// Then at most one push per owned ref this often: 2 s.
	QueueInterval time.Duration
	// Added to an attempt's time bound (10 min, or 30 for a push in parts) before it is taken for dead without the
	// head having moved: 15 min, past any clock skew a statement's bound allows.
	JournalResolveMargin time.Duration
	// A pending attempt's outcome is asked again this often, beside each hint: 1 min.
	JournalResolveInterval time.Duration
	// Versions replayed between two settles, each batch flushed before its ref moves: 64.
	ReplayBatchVersionCount int
	// Every followed ref is replayed this often, beside hints and pushes' answers: 1 h, as a hint is lossy.
	SyncResyncInterval time.Duration
	// How long a mount or a git session waits for the repo's first key on a device that was given the repo a moment ago
	// (awaitFirstKey), inside the bound of ur's control call: 20 s, past the 15 s and jitter after which another writer
	// delivers what the admitting device did not. Nonpositive asks once.
	FirstKeyTimeout time.Duration
	// Conflict branches a ref may have before its sync stops settling, its local ref left alone: 64 (QD-602).
	ConflictBranchCount int
	// Between two git gc runs of one mount: 24 h.
	GcMinInterval time.Duration
	// git gc runs once `git count-objects -v` shows more loose objects than this, 2,000, or more packs than
	// GcPackCount, 50: a replay writes a pack each flush (DESIGN-DETAILS 8.2.11).
	GcLooseObjectCount int
	GcPackCount        int
	// What git gc prunes: unreachable objects older than this, 14 days, so a push refused or a replay stopped can
	// still be fetched again or resumed within it (DESIGN-DETAILS 8.2.11).
	GcPruneAge time.Duration
	// What one trim pass of a mount reads back from the store's holder before replays go first: 64 MiB, one segment at
	// the least (evs_local_trim.go).
	TrimPassByteCount int64
	// A cached segment the holder did not show is asked for again after this: 24 h.
	TrimRetryInterval time.Duration
	// The largest file, and the largest base, a write diffs: 8 MiB, past which a file is chunks anyway (§11.7); 1 MiB on
	// a phone, which never diffs a file over 1 MiB (§11.7's traps; ApplyMobileEvsSettings).
	DiffMaxByteCount int64
	// Segments one push uploads at once: 4 (§11.8's client step 2); 2 on a phone, which runs at most 2 transfers
	// (§11.11's mobile row; ApplyMobileEvsSettings), and 1 on a browser Worker, whose fetch transport holds each
	// upload's whole body (ApplyWorkerEvsSettings).
	UploadConcurrency int
	// Parts one push posts at once: 4 (§11.8's parts row); 2 on a phone (ApplyMobileEvsSettings), 1 on a browser Worker
	// (ApplyWorkerEvsSettings).
	PartConcurrency int
	// The new slots' bodies, framed as payload section 7, past which WritePaths splits a write into pushes each
	// within them (evs_write_split.go): the format's SealSlotBodiesMaxByteCount, 1 MiB, past which a push in parts'
	// seal cannot carry them (QD-819). At most that bound; a write whose bodies pass a lower one splits whether or not
	// it would go in parts.
	PushSlotBodiesByteCount int
	// How many times one push id's request, an upload or a lease goes again after a 429, a 503 or no answer, each one
	// attempt at a time with the same bytes (§11.8's retry id row): 40, past which the statement's own 10 min ends it.
	PushRetryCount int
	// The longest one wait between those attempts, whatever retry_after_ms says: 60 s.
	PushRetryMaxWait time.Duration
	// How long a call rides out the token exchange's invalid_scope, no scope it asked granted in the newest state api's
	// gate holds, from the first such answer, before it ends with it: 5 s, §8.9's target for an entry to reach server
	// gates, which a grant this device already acts on may not have reached at api (QD-1226, question
	// evs-refusal-retry-followups-grant-gate-window). A write asks again ReadRetryWait apart (retryRefusingNothing), a
	// lease at its doubling wait and a delivery ReadRetryWait apart (evs_subscribe.go), each at most this long after its
	// first refusal. Positive.
	ExchangeScopeWaitTimeout time.Duration
	// How many times one write builds its push again, under a new push id, after a refusal that asks for it
	// (SEGMENT_STALE, SEGMENT_GONE, SLOT_STALE, GATE_CLOSED, BASE_STALE, TIME_STALE), or re-tokenizes it after 412
	// PATH_EPOCH, the two counted together: 8.
	PushRebuildCount int
	// How many times a write that insists (EvsWritePathsArgs.insists) starts over, with PushRebuildCount rebuilds anew,
	// where the ref's other writers overtook every plan of it and nothing of it was taken or refused: 8.
	PushOvertakenCount int
	// A retoken keeps a segment's receipt while it is under this old, 22 h, and uploads the segment again past it,
	// since evs adopts an upload only under 24 h old (DESIGN-DETAILS 9.2.5).
	RetokenReceiptMaxAge time.Duration
	// A creation a mapper's block holds (412 PATH_EPOCH_DUE, §11.6's block row) is planned again after its
	// retry_after_ms, or this long when it names none, 10 s, or at the ref's next verified head, whichever comes first,
	// at most PushRetryCount times before the caller gets EVS_PATH_EPOCH_DUE.
	PathEpochDueWait time.Duration

	// DESIGN-DETAILS 9.2.2's client settings. A new name is tokenized only on a head verified this recently: 5 s,
	// the window §11.5 publishes, in which a name's token sent on the epoch just left can reach evs after a cut-over.
	EpochFreshFor time.Duration
	// The most epochs one read names a path in: 8, what evs takes (ReadPathMaxEpochCount).
	ReadEpochCount int
	// The format's bound on the epochs one read names a path in (EvsFormatSettings.ReadPathMaxEpochCount), which a
	// read keeps to whatever ReadEpochCount says.
	ReadPathMaxEpochCount int
	// The verified listings a client keeps in memory for lookups and searches, by ref, directory and head version, a
	// search visiting every directory of a repo: 2,048.
	ListingCacheCount int
	// The verified files and push records a client's reads keep in memory for one another, in all: 16 MiB, and 2 MiB on
	// a phone, 4 MiB in a Worker, whose memory is far less. Zero shares nothing, and each read works alone.
	ReadShareByteCount int64 `settings:"zero"`
	// The largest file kept or read once for many callers: 1 MiB, four times what evs_read gives an agent at once, and
	// 256 KiB on a phone. A larger one is read alone, so its bytes stay in the read's own budget.
	ReadShareValueByteCount int64 `settings:"zero"`
	// How long a caller waits for a read another caller has in flight while evs sends nothing of its answer, before it
	// joins a newer one or asks for itself: 2 s, longer than evs ordinarily takes to begin an answer, and little beside
	// RequestTimeout, which a request with no answer takes, and which it waits for others' reads in all.
	ReadJoinTimeout time.Duration
	// The files and directories this device's own pushes changed that a client remembers for each ref, the newest ones,
	// so that a listing cached before a push shows what the push wrote and removed while the store's holder is away
	// (evs_list_offline.go). A listing cached before one it no longer remembers is the holder's to give: 1,024.
	OwnChangeCount int
	// The checked file versions a client keeps in memory, each ref's at its newest head searched, so that the searches
	// of one run ask evs once which files an index still speaks for: 65,536.
	FileVersionCacheCount int
	// The merged indexes a client keeps in memory, each ref's at its newest head searched, so that a run's next search
	// reads no shard again, nor any at all once the store is out of reach: 32 MiB of them, each for an hour after its
	// last search.
	SearchIndexCacheByteCount int64
	SearchIndexKeepTimeout    time.Duration
	// The text a client keeps in memory of the files its reads showed, against which its device's searches confirm
	// their hits: 16 MiB, 5 on a phone (ApplyMobileEvsSettings), none of a file past 4 MiB, each for an hour after its
	// last use.
	SearchTextCacheByteCount int64
	SearchTextMaxByteCount   int64
	SearchTextKeepTimeout    time.Duration
	// The memory a client gives to what it holds for a person's looks at their repos (evs_look.go), all repos
	// together: 8 MiB. A look past it asks evs, as any other read does.
	LookHeldByteCount int64
	// The pushes past a ref's names partition a find reads, the newest first, and a writer folds in: 256. Zero reads
	// none, so a ref any writer without the partition pushed to reads "indexing".
	NamePushCount int
	// The paths those pushes change, at most, in one reading: 4,096.
	NameChangeCount int
	// The newest buckets of ur/index whose slots a find of a git-mode ref reads for what the index holds of it: 2, so a
	// month's first days still show the month before. Non-positive reads none and takes the ref's log from its start.
	NameCoverageBucketCount int
	// The names a client keeps decoded in memory, over all its refs, so that a find reads a ref's partition again only
	// once the ref or its index moved: 250,000, a phone's or a browser's 20,000. A ref of more is read at every find.
	NamesHeldCount int
	// A writer raises evs_alarm epoch_overdue this long past a due's due_by_ms: 1 h (§11.6's alarm row).
	EpochOverdueAfter time.Duration
	// And raises it again for the same ref and due generation at most this often: 24 h (DESIGN-DETAILS 9.2.8).
	EpochOverdueAlarmInterval time.Duration
	// The most rounds one read takes across epoch moves, lookups and second asks before it gives up: 8.
	ReadEpochRoundCount int
	// §11.6's commit and due rows as the format sets them (EvsFormatSettings): the sources a head lists at most and
	// those every epoch waits while, all being batched (QD-1046), which the status, the alarm and the mapper wait by,
	// and how long after it is first held a REMOVE generation no head records falls due.
	PathEpochMaxSourceCount        int
	PathEpochBatchedMaxSourceCount int
	PathEpochBatchedDelay          time.Duration
	// §11.6's block row as the format sets it: a mapper whose tail evs refused MapTailRefusalCount times asks evs to
	// stop creation on the ref this long past due_by_ms, 10 min, for this long, 2 min, the most evs grants.
	MapBlockAfterDue time.Duration
	MapBlockDuration time.Duration
	// The ticks the mapper's loop holds asked and not yet run before a further ask is dropped, which its timer then
	// covers: 64.
	MapperWakeCount int

	// DESIGN-DETAILS 9.2.2's mapper settings (evs_epoch_map.go). A mapper that did not rotate starts within a random
	// delay below this, 10 min, so two do not upload one map at once.
	MapperSpread time.Duration
	// A batched epoch is mapped this long before its due_by_ms: 2 h.
	MapperBatchedLead time.Duration
	// A map's part closes at this size: 7 MiB, under evs's 8 MiB; 1 MiB on a phone, whose signing holds a part about
	// twice within R-EVS-14's 4 MiB (ApplyMobileEvsSettings).
	MapPartFillByteCount int
	// Parts uploaded at once: 4; 2 on a phone (ApplyMobileEvsSettings), 1 on a browser Worker (ApplyWorkerEvsSettings).
	MapUploadCount int
	// A map whose oldest part is older than this is abandoned: 20 h, as evs takes parts under 24 h old.
	MapMaxAge time.Duration
	// Tail refusals of one map before its mapper asks evs for the block: 2.
	MapTailRefusalCount int
	// An erasure with no ERASE for this long is stalled, another device's to finish: 25 h (§11.12's reconcile row).
	ErasureStallAfter time.Duration
	// A phone maps only while its index holds at most this many names, §11.6's bound: 100,000. Read only where
	// MapperMobile is set.
	MobileMapNameCount int
	// Whether this host is a phone, which maps only within MobileMapNameCount (ApplyMobileEvsSettings): the desktop
	// daemon is not.
	MapperMobile bool
	// The most listings a listed index takes for one verified head to stand through a whole one: 8.
	ListedIndexRoundCount int
	// How many times a seal posts its parts again after 409 PARTS_MISSING: 3.
	PartsMissingRetryCount int
	// A git-mode push's seal lease, which it takes after its segments and before its parts: 120 s, the most evs grants
	// (§11.8's lease row).
	SealLeaseDuration time.Duration
	// How long a git-mode push in parts holds its seal lease before it takes it again, before its next part and before
	// its seal, so a push whose parts post past one lease keeps it (DESIGN-DETAILS 8.2.5's step 7; evs answers 200 for
	// a live lease of the push's own): 60 s, half of SealLeaseDuration. Non-positive takes it once.
	SealLeaseRenewInterval time.Duration
	// A deposit whose drop key the depositor rule does not take yet (ErrGkmWait: no newer rotation has reached this
	// device, or the newest lapsed) asks again after DropKeyWait, 30 s, at most DropKeyWaitCount times, 20, before
	// the caller gets ErrGkmWait (§11.12's deposits row: it waits for a newer rotation).
	DropKeyWait      time.Duration
	DropKeyWaitCount int
	// A repo a sidecar with no leaf creates waits keying for a member device to form its group (QD-638): CreateRepo
	// asks gkm for its generation 1 again after GroupFormWait, 10 s, at most GroupFormWaitCount times, 12, two of
	// gkm's 60 s pending hints, before it answers ErrEvsRepoKeying with the repo made, which a later CreateRepo with
	// ResumeRepoId waits on again. A non-positive count asks once.
	GroupFormWait      time.Duration
	GroupFormWaitCount int
	// A Team's directory and team record (team_repos.go): the network's first Owner device files them at once, and any
	// other device that may waits TeamRepoOtherWait, 1 min, first, so that two do not file at once; as long after it
	// first sees one another device filed, it asks evs whether that one stands and goes on with it if not. What fails
	// goes again after TeamRepoRetryWait, 10 s, doubled to at most TeamRepoMaxRetryWait, 10 min. Where the log shows
	// members and api's last word is no Team, this device asks api again as the log moves, TeamRepoTierWait, 1 min,
	// apart.
	TeamRepoOtherWait    time.Duration
	TeamRepoRetryWait    time.Duration
	TeamRepoMaxRetryWait time.Duration
	TeamRepoTierWait     time.Duration
	// Signing a merged repo's EvsMoved again after the device that signed it (sidecar_moved_again.go). A removal, its
	// review and a base each look at all the repos they concern within MovedAgainWait, 10 s, and one repo's or one ref's
	// step takes no longer, so a store that does not answer keeps nobody longer and one that does is asked to the end,
	// MovedAgainParallelCount, 4, at once. Of several devices that may, each after the first waits its
	// place times MovedAgainTurnWait, 1 min. One that fails goes again after MovedAgainRetryWait, 10 s, doubled to at
	// most MovedAgainMaxRetryWait, 10 min, until it stands. A config writer holds a base over one that is owed
	// still, from when it saw the end: its own loop's for MovedAgainHold, 1 h, and one a person's change or a removal
	// waits for for MovedAgainSaveHold, 1 min, so a store that takes none ends no network's log.
	MovedAgainWait          time.Duration
	MovedAgainParallelCount int
	MovedAgainTurnWait      time.Duration
	MovedAgainRetryWait     time.Duration
	MovedAgainMaxRetryWait  time.Duration
	MovedAgainHold          time.Duration
	MovedAgainSaveHold      time.Duration
	// How many times CreateRepo files and places again under another id after evs answers 409 REPO_PLACED, another
	// creator having placed its id first (§11.8's place row; QD-927): 2. Each files a RepoCreate of its own.
	RepoPlacedRetryCount int
	// The groups step's mends, each a lifecycle route of no statement of its own (EvsRepo.ReseedPlace): a repo
	// re-seeded as deleted whose repo/ the step found keying, and activated, goes to deleted by a DELETE (owner decision
	// 602), and a restored repo whose repo/ the place created deleted goes to active by a restore (owner decision 618).
	// evs answers either 409 STATEMENT_MISSING while its projection does not yet hold the RepoDelete or RepoRestore
	// this device's state shows, which is asked again after ReseedDeleteWait, 1 s, at most ReseedDeleteWaitCount
	// times, 30, six of §8.9's 5 s targets for a statement to reach the gates, before the step answers the refusal
	// with repo/ left as the place or activate left it. A non-positive count asks once.
	ReseedDeleteWait      time.Duration
	ReseedDeleteWaitCount int

	// §11.10's lease row: a subscription rereads its head fresh this long after its lease's 200, 5 s, so a commit an
	// evs process matched against leases read before the write is caught.
	SubscribeRereadDelay time.Duration
	// §11.10's renew row: a lease is renewed once it is this old, 24 h, at a random time within SubscribeRenewWindow,
	// 1 h, never because of a reconnect.
	SubscribeRenewAge    time.Duration
	SubscribeRenewWindow time.Duration
	// §11.10's gap row: every subscribed ref is read fresh, and its leases listed, this often at a random offset, 1 h.
	SubscribeResyncInterval time.Duration
	// §11.10's gap row: after an incomplete reset a background daemon first waits a random time below this, 10 min.
	SubscribeResetMaxWait time.Duration
	// A lease that did not answer 200 is tried again after this, doubling to SubscribeRetryMaxWait: 1 s to 5 min. A
	// final refusal waits SubscribeResyncInterval, the hourly resync's pace (§11.10's gap and loss rows), which
	// SubscribeRetryMaxWait does not cap.
	SubscribeRetryMinWait time.Duration
	SubscribeRetryMaxWait time.Duration
	// How many tries Subscribe makes itself before it answers with the lease still owed, which the rounds keep
	// trying: 8.
	SubscribeRetryCount int
	// Whether this host is a background daemon, which waits out SubscribeResetMaxWait after an incomplete reset: the
	// desktop daemon is; an app in the foreground, a phone's (ApplyMobileEvsSettings), is not.
	SubscribeBackground bool
	// Whether only the subscriptions that wake the app (EvsSubscribeArgs.Wakes) keep their leases once this client
	// closes, or was killed: a phone's (ApplyMobileEvsSettings), since every lease left standing wakes the closed app
	// (§18.7), and a vault leased whole would at each model call (owner decision 573).
	SubscribeWakesOnly bool
	// With SubscribeWakesOnly, how long Close takes at most to delete the other leases: 3 s, of the few that an OS
	// leaves an app that is ending. One that evs hasn't let go by then stays stored as ended, and the next start deletes
	// it. Non-positive leaves them all to that.
	SubscribeCloseTimeout time.Duration
	// The paths one Subscribe takes, each a lease's token prefix: the format's bound on a lease request
	// (EvsFormatSettings.SubscriptionMaxPrefixCount), 16.
	SubscribeMaxPrefixCount int
	// The statements a pin raise of a followed ref carried that the subscriber holds for the ref's next delivery of
	// its changes (evs_subscribe.go's marks row): 1,024 a ref, at most about 4.2 MiB of statements at their 4,334-B
	// bound (owner decision 821), none once delivered, which is a round or so later. Past it a delivery reads the rest
	// from GET .../log. Positive.
	SubscribeHeldStatementCount int

	// §16.2's evs_write on a git-mode ref (owner decision 141; EVS1-M3-01): how many tips WriteAtTip commits on
	// while the path stays at its base version, a moved tip building the commit again on the newer one: 3.
	WriteAtTipTryCount int
	// The most of one tree, commit or tag the local tier's object reader holds in memory: 64 MiB, past git's own
	// sizes; a blob of any size streams (evs_local_tree.go). A larger object is read through and refused.
	LocalObjectByteCount int64
	// The local tier's object reader's buffer over `git cat-file --batch`: 64 KiB.
	LocalObjectReadBufferByteCount int
	// How many of a path's versions Lookup walks back from its newest for the first after an action's base_version
	// (§16.6's evs row): 10,000. Past it Lookup answers ErrEvsLookupUnknown, which leaves the use uncertain.
	LookupVersionCount int
	// The newest storage format this client reads (§11.6's format row; D-EVS-39): 2. At 1 it reads as a format-1
	// client does, answering every format-2 construct FORMAT_UNSUPPORTED, which a rollback and FS-72's tests run
	// (EVS2-M10-30), and it writes format 1 (WritesFormat2).
	MaxFormat int
	// Retries from a fresh head when a versionless file is replaced during ReadHead or an index changes during
	// IndexStatus. Default 3. Zero leaves each read with one attempt.
	ReadReplacedRestartCount int
	// The most bytes of a segment between two records small files read together lie in that are asked for with them,
	// 64 KiB, evs's own block of a segment. Non-positive asks for each apart.
	ReadJoinGapByteCount int64
	// How many times a read whose head another read of the same client raised the pin past while it was in flight,
	// and which the pin store cannot place on the pinned history, is read again, fresh, before it answers
	// ErrEvsReadStale: 4. Each read again asks at the pin then, which only a further overlapping raise passes again.
	ReadStaleRetryCount int
	// How many of a ref's newest pushes the client keeps what search counts them by (evs_search_notes.go): 256, a few
	// tens of bytes each. Non-positive keeps none, so a push its writer left unindexed is not counted.
	SearchNoteMaxCount int
	// The chains a client keeps per ref while a read of it is in flight, C at each version its other reads' raises
	// walked, which judge a head a raise passed (evs_pin_store.go's header): 1,024, at most about 64 KiB a ref and
	// none once no read is in flight, the oldest out first, past which such a head is read again.
	PinChainCount int
	// How many statements' signatures a client keeps as found good, so that a walk that meets one again computes none
	// (evs_verified_signatures.go): 8,192, at most about 2 MiB, the pushes of a few busy repos. Non-positive keeps none.
	VerifiedSignatureCount int
	// What evs may serve of a repo's import, its refs with it (evs_imported.go), in bytes: 1 MiB, some 18,000 refs, which
	// is also the most a driver signs for.
	ImportedMaxByteCount int64
	// How long one ask for a repo's import may take, its retries with it, before the head it was to explain is judged with
	// no import (evs_imported.go's unanswered row): 30 s, or half of what its caller has left where that is less.
	ImportAskTimeout time.Duration
	// How long after an ask that had no answer a read asks again: 10 s.
	ImportAskAgainInterval time.Duration
	// How long after a try that did not send every ERASE an import predates a read of the repo tries again
	// (evs_erase_kept.go): 1 min.
	ImportedAgainInterval time.Duration
	// How long a reader waits for its authorization log to reach a statement's pin above the newest state it holds,
	// before it withholds the statement as ErrConfigPinAhead (QD-1202, as §10.9's judged row has it for gkm: one above
	// my tip waits until I reach it, one I cannot reach being withheld): one follow's bound,
	// ConfigClientSettings.FollowTimeout, 60 s, since the wait asks its follower for a follow, which reaches the pin
	// wherever api serves it. Non-positive withholds at once.
	AuthPinWaitTimeout time.Duration

	// §11.11's git-lfs rows (evs_lfs_*.go). A git-lfs pointer is shorter than this, 1,024 bytes, git-lfs's own bound
	// (docs/spec.md): a longer blob is no pointer and requires nothing (R(c)'s requires row).
	LfsPointerMaxByteCount int64
	// The largest object the store and the transfer agent take, refused by name past it (EVS_FILE_TOO_LARGE):
	// 2,147,483,648 bytes, the file cap through M10 (plan-EVS2-file-cap).
	LfsObjectMaxByteCount int64
	// The objects one head read of ur/lfs asks for: 64 (§11.11's store row).
	LfsHeadReadPathCount int
	// The newest versions the store keeps in memory, least recently used out: 65,536.
	LfsNewestCacheCount int
	// The transfer agent precedes an object's complete event with a progress event when it is at least this large:
	// 8 MiB, a segment's bound, past which git-lfs's progress bar otherwise sits still.
	LfsProgressByteCount int64
	// The tip check (evs_lfs_tipcheck.go): an object whose newest version was signed under LfsFreshAge ago, 5 days,
	// is fresh; a check over LfsCheckMaxAge old, 1 h, runs again before a push id's first POST; and the hook names up
	// to LfsMissingShownCount, 20, of the objects it finds missing.
	LfsFreshAge          time.Duration
	LfsCheckMaxAge       time.Duration
	LfsMissingShownCount int
	// The daily prune (evs_lfs_prune.go; plan-EVS2-lfs-settings, QD-258): N, the window, is LfsPruneWindow, 30 days,
	// while the settings file sets none, and never under LfsPruneWindowFloor, 7 days, on which the tip check's 5-day
	// freshness rests; `ur evs lfs window` takes 7 to LfsWindowMaxDays, 365; and a prune whose removal loses
	// path-level CAS runs again from its start read at most LfsPruneRerunCount times, 3. One push removes up to
	// LfsPruneRemoveCount objects, 256, and a ref's log is walked LfsPruneWalkVersionCount versions at a time, 1,024.
	LfsPruneWindow           time.Duration
	LfsPruneWindowFloor      time.Duration
	LfsWindowMaxDays         uint32
	LfsPruneRerunCount       int
	LfsPruneRemoveCount      int
	LfsPruneWalkVersionCount int
	// The most versions of a store's settings file a prune reads for the newest one an admin signed: 10,000, past which
	// it prunes nothing. Positive.
	LfsSettingsVersionMaxCount int

	// The drop engine (evs_drop_lineage.go, evs_drop_preview.go). A head-mode device walks at most this much history
	// for one drop, 4 MiB, counted at a statement's bound a version, past which a device that mirrors the repo drops
	// it (QD-705's HeadDropFetchByteCount).
	HeadDropFetchByteCount int64
	// A dry run is read again every DropPreviewPollInterval, 2 s, at most DropPreviewPollCount times, 300, before the
	// command gives up on it.
	DropPreviewPollInterval time.Duration
	DropPreviewPollCount    int
	// The latest a DROP's deletions start after its window's end: 26 h 12 min (§11.7's action row; owner decisions 204,
	// 397), which a file erasure by history shows as its finish (evs_file_erase.go).
	DropDeleteStartAfter time.Duration
	// The erasure previews a client keeps for EraseFile to name: 16, the oldest out first.
	FileErasePreviewKeepCount int
	// The most a file's indexed text outgrows its stored bytes by, 4, and the most search documents of one file erasure
	// its ref's erasure set holds at once, 256, both as mail's erasures read them (MailEraseSettings). An erasure of more
	// goes out in parts, a CUT each (evs_index_parts.go), at most FileErasePartMaxCount of them, 64: 16,384 documents,
	// twice what a file of EvsFileMaxByteCount gives.
	FileEraseTextGrowthFactor int
	FileEraseDocumentMaxCount int
	FileErasePartMaxCount     int
	// The most keys one ERASE names where a file erasure has evs finish the slots of its committed ERASEs, 512, as a
	// record's erasure names at most (RecordEraserSettings.EraseKeyCount). 0 or less names all at once.
	FileEraseKeyCount int
	// Between tries of a file erasure this device has not finished (evs_file_erase_journal.go), a CUT's that a ref's full
	// erasure set made wait among them: 10 min, doubling after each that fails to 6 h, so one that keeps failing files
	// at most four of a day's dry runs. 0 runs none by itself.
	FileEraseRetryInterval time.Duration
	FileEraseRetryMaxWait  time.Duration
	// Who may still hold a copy of what an erasure destroyed (evs_erase_holders.go): the newest statements of a ref
	// read for what each device has synced past, 512, and 128 on a phone or a browser Worker. A device whose newest
	// one is older than these stays listed.
	HolderStatementCount int
	// What peers say they hold, kept from HeadCheck (evs_peer_refs.go): 4,096 of (device, ref), the oldest out first,
	// each written again only as its version rises or once it is an hour old.
	PeerRefNoteCount    int
	PeerRefNoteInterval time.Duration
	// Drops names at most this many paths a drop covers: 1,024 (I-13).
	DropNamesCount int
	// The completed dry runs a client keeps for DropHistory to name by preview id, 16, the oldest out first
	// (evs_drop_push.go).
	DropPreviewKeepCount int
	// A cancel is refused on this device within DropCancelMargin of its drop's not_before_ms, 60 s, as evs refuses one
	// (§11.7's action row; owner decision 183).
	DropCancelMargin time.Duration
	// A drop or cancel this device committed is listed as committed for DropWordKeepDuration, 26 h, where evs's drop table
	// does not say it yet: evs appends it after its reply, and evacuation within 26 h where that is lost (§11.13's who row).
	DropWordKeepDuration time.Duration
	// The checked DROP bodies a device keeps sealed on storage, 4 MiB a client, least recently used out, which a read
	// names in held_drops so evs sends none of them again (DESIGN-DETAILS 10.2.2's DropBodyKeepByteCount, 10.2.3).
	DropBodyKeepByteCount int64
	// A read whose reply left out a drop body the reader lacks is read again at most DropBodyReadCount times, 4, its
	// missing body first each time (10.2.3's reply size).
	DropBodyReadCount int
	// A device with no full mirror looks for executed drops behind its own reads (evs_drop_executed.go): a repo's once each
	// DropFollowInterval, 24 h, 0 never; again after DropFollowRetryInterval, 1 h, where a pass left something, which is
	// also the soonest it asks a repo twice; and at most DropFollowCount drops a pass, 16.
	DropFollowInterval      time.Duration
	DropFollowRetryInterval time.Duration
	DropFollowCount         int
	// `ur status` names at most StatusPathCount versioned paths whose history holds most of a ref's storage, 5
	// (evs_storage_status.go).
	StatusPathCount int
	// The page of old versions walks a ref of at most OldVersionsPushCount versions, 4,000, reading the records of
	// OldVersionsReadCount pushes at once, 8 (evs_old_versions.go).
	OldVersionsPushCount int
	OldVersionsReadCount int

	// The cache of a store another device holds (evs_mirror_cache.go; §11.11's cache, evict and offline rows,
	// D-EVS-76). CacheByteCount is the cap of a client whose composition names none, D-CORE-24's:
	// SidecarStorageSettings' CacheByteCount on the leg, 2 GiB on phones and browsers and 0, none, on desktops. A
	// Sidecar's own clients take the person's choice over its Storage settings (EvsClientArgs.CacheCap).
	CacheByteCount int64 `settings:"zero"`
	// The cache index's pages, 256, fixed when a store's cache is first made: each a sealed file of the entries whose
	// key hashes to it, so a change rewrites one page and memory holds one at a time.
	CachePageCount int
	// How coarsely the cache keeps a file's last access, 1 h: eviction takes the oldest bucket first, and a read
	// rewrites an entry's page at most once a bucket.
	CacheAccessGranularity time.Duration
	// How often a read of content the cache lacks asks the store's holder again while it waits, 30 s, the link's own
	// redial interval (SidecarStorageSettings.HolderRetryInterval); the link's change of state wakes it at once
	// (§11.11's offline row; evs_read_offline.go).
	OfflineReadRetryInterval time.Duration

	// The write queue of a store another device holds (evs_queue.go, evs_queue_deliver.go; §11.11's queue row,
	// D-EVS-76). A queue that cannot deliver asks again every QueueRetryInterval, 30 s, the link's own redial interval,
	// beside the holder link's change of state and an endpoint swap, which wake it at once. An ended change's outcome
	// stays QueueOutcomeKeep, 7 days, for QueueLookup and a change based on it. A SENT attempt's resolve reads
	// QueueResolveWalkCount versions of the history a page, 64. A queued content goes to the cache in chunks of
	// QueueChunkByteCount, 4 MiB, each within a segment's 8 MiB. A change the holder doesn't take is sent again after
	// QueueRetryInterval, then after twice as long each time up to QueueRetryMaxInterval, 5 min. What can pass (no room,
	// too busy, a key or a token that is missing for the moment) never ends it. A failure of which nothing says that it
	// passes ends it after QueueFailureCount tries, 8, with its content kept for the person (evs_queue_conflict.go). A
	// change that other writers overtook is planned again without a count. QueueByteCount bounds what the changes that
	// wait and those kept for the person hold here, 8 GiB, a phone's 4 GiB and a browser's 1 GiB: past it a new write is
	// refused where it is made (ErrEvsQueueFull). A queue that holds nothing takes any one write.
	QueueRetryInterval    time.Duration
	QueueRetryMaxInterval time.Duration
	QueueByteCount        int64
	QueueOutcomeKeep      time.Duration
	QueueResolveWalkCount int
	QueueChunkByteCount   int64
	QueueFailureCount     int

	// The most bytes of the network's names partitions this device keeps (DESIGN-COMPUTE §39.5, Q-FILE-8): 0 keeps
	// every one, as desktops, the daemon and enclaves do. Phones and ur.io's page Worker keep 32 MiB, about 250,000
	// paths, the repos opened or searched most recently first, and fetch the rest at "Search more"
	// (ApplyNamesCacheEvsSettings).
	NamesCacheByteCount int64 `settings:"zero"`
	// The device in words, "on this phone", where a find says which repos it did not search. Set beside
	// NamesCacheByteCount.
	NamesCacheWhere string `settings:"zero"`
}

// The leg's evs settings: the desktop daemon's, a phone's on the phone legs (ApplyMobileEvsSettings) and a browser
// Worker's on js/wasm (ApplyWorkerEvsSettings; owner decision 815).
func DefaultEvsSettings() *EvsSettings {
	settings := &EvsSettings{
		RequestTimeout:           55 * time.Second,
		ReadRetryCount:           3,
		HolderReadRetryCount:     1,
		ReadRetryMaxWait:         30 * time.Second,
		ReadRetryWait:            1 * time.Second,
		ReadResumeByteCount:      64 * 1024,
		ReplyMaxByteCount:        4 * 1024 * 1024,
		LogReplyMaxByteCount:     5 * 1024 * 1024,
		LogRequestStatementCount: 128,
		CatchUpByteCount:         4 * 1024 * 1024,
		HeadForkAlarmCount:       16,
		HeadReadRecordCount:      65536,
		DeltaBaseMemoryByteCount: 1024 * 1024,
		PushPartReadCount:        64,
		HistoryVersionCount:      1000,
		ErasePortionKeyCount:     256,
		MovedFoldPageCount:       128,
		MovedFoldReplyByteCount:  evsMovedFoldReplyDefaultByteCount,
		MovedVouchChainCount:     1024,
		MigrationRefPageCount:    EvsMigrationRefsPageMaxCount,
		ReplayOrderMaxPathCount:  1024 * 1024,
		ReplayOrderMaxEntryCount: 256 * 1024,
		TreeCacheByteCount:       64 * 1024 * 1024,
		ObjectSinkChunkByteCount: 64 * 1024 * 1024,
		OverlayBaseSearchCount:   10000,
		ImportPushPartCount:      512,
		ImportPushByteCount:      32 * 1024 * 1024 * 1024,
		ImportPostTime:           10 * time.Minute,
		ImportCommitEstimate:     1024,
		ImportStepPartCount:      960,
		ImportStepPostTime:       20 * time.Minute,
		ImportStepUploadTime:     18 * time.Hour,
		ImportHelperCount:        64,
		ImportHelperDepth:        8,
		SegmentWholeByteCount:    256 * 1024,
		GitCommandTimeout:        5 * time.Minute,
		GitLockMargin:            1 * time.Minute,
		GitFetchSilentMaxTimeout: time.Hour,
		GitMovingMaxTimeout:      7 * 24 * time.Hour,
		GitLeftPassTimeout:       10 * time.Second,
		GitErrorByteCount:        64 * 1024,
		RefLockTimeout:           3 * time.Minute,
		GitNamesWaitTimeout:      20 * time.Second,
		GitNamesPollInterval:     100 * time.Millisecond,
		ReceiveWaitTimeout:       3 * time.Minute,
		ReceiveBlobMaxByteCount:  EvsFileMaxByteCount,
		ReceivePublishTimeout:    30 * time.Minute,
		ReceiveRefCount:          4,
		QueueFirstDelay:          250 * time.Millisecond,
		QueueInterval:            2 * time.Second,
		JournalResolveMargin:     15 * time.Minute,
		JournalResolveInterval:   time.Minute,
		ReplayBatchVersionCount:  64,
		SyncResyncInterval:       time.Hour,
		FirstKeyTimeout:          20 * time.Second,
		ConflictBranchCount:      64,
		GcMinInterval:            24 * time.Hour,
		GcLooseObjectCount:       2000,
		GcPackCount:              50,
		GcPruneAge:               14 * 24 * time.Hour,
		TrimPassByteCount:        64 * 1024 * 1024,
		TrimRetryInterval:        24 * time.Hour,
		DiffMaxByteCount:         8 * 1024 * 1024,
		UploadConcurrency:        4,
		PartConcurrency:          4,
		PushSlotBodiesByteCount:  DefaultEvsFormatSettings().SealSlotBodiesMaxByteCount,
		PushRetryCount:           40,
		PushRetryMaxWait:         60 * time.Second,
		ExchangeScopeWaitTimeout: 5 * time.Second,
		PushRebuildCount:         8,
		PushOvertakenCount:       8,
		RetokenReceiptMaxAge:     22 * time.Hour,
		PathEpochDueWait:         10 * time.Second,
		EpochFreshFor:            5 * time.Second,
		ReadEpochCount:           8,
		ListingCacheCount:        2048,
		ReadShareByteCount:       16 * 1024 * 1024,
		ReadShareValueByteCount:  1024 * 1024,
		ReadJoinTimeout:          2 * time.Second,
		OwnChangeCount:           1024,
		FileVersionCacheCount:    65536,
		LookHeldByteCount:        8 * 1024 * 1024,
		NamePushCount:            256,
		NameChangeCount:          4096,
		NameCoverageBucketCount:  2,
		NamesHeldCount:           250_000,
		EpochOverdueAfter:        time.Hour,
		ReadEpochRoundCount:      8,

		SearchIndexCacheByteCount:      32 * 1024 * 1024,
		SearchIndexKeepTimeout:         time.Hour,
		SearchTextCacheByteCount:       16 * 1024 * 1024,
		SearchTextMaxByteCount:         4 * 1024 * 1024,
		SearchTextKeepTimeout:          time.Hour,
		ReadPathMaxEpochCount:          DefaultEvsFormatSettings().ReadPathMaxEpochCount,
		EpochOverdueAlarmInterval:      24 * time.Hour,
		PathEpochMaxSourceCount:        DefaultEvsFormatSettings().PathEpochMaxSourceCount,
		PathEpochBatchedMaxSourceCount: DefaultEvsFormatSettings().PathEpochBatchedMaxSourceCount,
		PathEpochBatchedDelay:          DefaultEvsFormatSettings().PathEpochBatchedDelay,
		MapBlockAfterDue:               DefaultEvsFormatSettings().PathEpochBlockAfterDue,
		MapBlockDuration:               DefaultEvsFormatSettings().PathEpochBlockMaxDuration,
		MapperWakeCount:                64,

		MapperSpread:                   10 * time.Minute,
		MapperBatchedLead:              2 * time.Hour,
		MapPartFillByteCount:           7 * 1024 * 1024,
		MapUploadCount:                 4,
		MapMaxAge:                      20 * time.Hour,
		MapTailRefusalCount:            2,
		ErasureStallAfter:              25 * time.Hour,
		MobileMapNameCount:             100000,
		ListedIndexRoundCount:          8,
		PartsMissingRetryCount:         3,
		DropKeyWait:                    30 * time.Second,
		DropKeyWaitCount:               20,
		GroupFormWait:                  10 * time.Second,
		GroupFormWaitCount:             12,
		TeamRepoOtherWait:              time.Minute,
		TeamRepoRetryWait:              10 * time.Second,
		TeamRepoMaxRetryWait:           10 * time.Minute,
		TeamRepoTierWait:               time.Minute,
		MovedAgainWait:                 10 * time.Second,
		MovedAgainParallelCount:        4,
		MovedAgainTurnWait:             time.Minute,
		MovedAgainRetryWait:            10 * time.Second,
		MovedAgainMaxRetryWait:         10 * time.Minute,
		MovedAgainHold:                 time.Hour,
		MovedAgainSaveHold:             time.Minute,
		RepoPlacedRetryCount:           2,
		ReseedDeleteWait:               time.Second,
		ReseedDeleteWaitCount:          30,
		SealLeaseDuration:              120 * time.Second,
		SealLeaseRenewInterval:         60 * time.Second,
		SubscribeRereadDelay:           5 * time.Second,
		SubscribeRenewAge:              24 * time.Hour,
		SubscribeRenewWindow:           time.Hour,
		SubscribeResyncInterval:        time.Hour,
		SubscribeResetMaxWait:          10 * time.Minute,
		SubscribeRetryMinWait:          time.Second,
		SubscribeRetryMaxWait:          5 * time.Minute,
		SubscribeRetryCount:            8,
		SubscribeCloseTimeout:          3 * time.Second,
		SubscribeBackground:            true,
		SubscribeMaxPrefixCount:        DefaultEvsFormatSettings().SubscriptionMaxPrefixCount,
		WriteAtTipTryCount:             3,
		LocalObjectByteCount:           64 * 1024 * 1024,
		LocalObjectReadBufferByteCount: 64 * 1024,
		LookupVersionCount:             10000,
		MaxFormat:                      2,
		ReadReplacedRestartCount:       3,
		ReadJoinGapByteCount:           64 * 1024,
		ReadStaleRetryCount:            4,
		SearchNoteMaxCount:             256,
		PinChainCount:                  1024,
		VerifiedSignatureCount:         8192,
		ImportedMaxByteCount:           1024 * 1024,
		ImportAskTimeout:               30 * time.Second,
		ImportAskAgainInterval:         10 * time.Second,
		ImportedAgainInterval:          time.Minute,
		AuthPinWaitTimeout:             DefaultConfigClientSettings().FollowTimeout,
		LfsPointerMaxByteCount:         1024,
		LfsObjectMaxByteCount:          2 * 1024 * 1024 * 1024,
		LfsHeadReadPathCount:           64,
		LfsNewestCacheCount:            65536,
		LfsProgressByteCount:           8 * 1024 * 1024,
		LfsFreshAge:                    5 * 24 * time.Hour,
		LfsCheckMaxAge:                 time.Hour,
		LfsMissingShownCount:           20,
		LfsPruneWindow:                 30 * 24 * time.Hour,
		LfsPruneWindowFloor:            7 * 24 * time.Hour,
		LfsWindowMaxDays:               365,
		LfsPruneRerunCount:             3,
		LfsSettingsVersionMaxCount:     10000,
		LfsPruneRemoveCount:            256,
		LfsPruneWalkVersionCount:       1024,
		HeadDropFetchByteCount:         4 * 1024 * 1024,
		DropPreviewPollInterval:        2 * time.Second,
		DropPreviewPollCount:           300,
		DropDeleteStartAfter:           26*time.Hour + 12*time.Minute,
		FileErasePreviewKeepCount:      16,
		FileEraseTextGrowthFactor:      4,
		FileEraseDocumentMaxCount:      256,
		FileErasePartMaxCount:          64,
		FileEraseKeyCount:              512,
		FileEraseRetryInterval:         10 * time.Minute,
		FileEraseRetryMaxWait:          6 * time.Hour,
		HolderStatementCount:           512,
		PeerRefNoteCount:               4096,
		PeerRefNoteInterval:            time.Hour,
		DropNamesCount:                 1024,
		DropPreviewKeepCount:           16,
		DropCancelMargin:               60 * time.Second,
		DropWordKeepDuration:           26 * time.Hour,
		DropBodyKeepByteCount:          4 * 1024 * 1024,
		DropBodyReadCount:              4,
		DropFollowInterval:             24 * time.Hour,
		DropFollowRetryInterval:        time.Hour,
		DropFollowCount:                16,
		StatusPathCount:                5,
		OldVersionsPushCount:           4000,
		OldVersionsReadCount:           8,
		CacheByteCount:                 DefaultSidecarStorageSettings().CacheByteCount,
		CachePageCount:                 256,
		CacheAccessGranularity:         time.Hour,
		OfflineReadRetryInterval:       30 * time.Second,
		QueueRetryInterval:             30 * time.Second,
		QueueRetryMaxInterval:          5 * time.Minute,
		QueueByteCount:                 8 * 1024 * 1024 * 1024,
		QueueOutcomeKeep:               7 * 24 * time.Hour,
		QueueResolveWalkCount:          64,
		QueueChunkByteCount:            4 * 1024 * 1024,
		QueueFailureCount:              8,

		SubscribeHeldStatementCount: 1024,
	}
	switch sidecarSettingsLeg {
	case sidecarLegIos, sidecarLegAndroid:
		ApplyMobileEvsSettings(settings)
	case sidecarLegWorker:
		ApplyWorkerEvsSettings(settings)
	}
	return settings
}

// What a browser Worker takes over the desktop daemon's (owner decision 815): segments, parts and the mapper's parts
// uploaded one at a time, since Go's fetch transport on js/wasm reads a request's whole body into memory before it
// sends it (net/http's roundtrip_js.go), so each upload holds its body, at most a segment's 8 MiB, within §18.4's 64
// MiB heap; and the smaller queue a browser's storage holds. The js legs' DefaultEvsSettings applies it.
func ApplyWorkerEvsSettings(settings *EvsSettings) {
	settings.UploadConcurrency = 1
	settings.PartConcurrency = 1
	settings.MapUploadCount = 1
	settings.HolderStatementCount = 128
	settings.ReadShareByteCount = 4 * 1024 * 1024
	settings.QueueByteCount = 1024 * 1024 * 1024
	ApplyNamesCacheEvsSettings(settings, "in this browser")
}

// What the design gives a phone over the desktop daemon's (owner decision 815): no diff past 1 MiB (§11.7's traps);
// segments and parts 2 at a time, as a phone runs at most 2 transfers (§11.11's mobile row); the mapper's parts closed
// at 1 MiB, as signing one holds it about twice, within R-EVS-14's 4 MiB, and uploaded 2 at a time (DESIGN-DETAILS
// 9.2.2), and held to §11.6's 100,000 names; and no wait after an incomplete reset, which only a background daemon
// takes (§11.10's gap row); a smaller queue; and in memory 2 MiB of the files it read and 5 MiB of their texts, one of the
// largest that is kept among them (a search reads a 3 MiB log again and again), which with all else a phone's storage keeps
// stay under 8 MiB (owner decision 1148). The phone legs' DefaultEvsSettings applies it; exported so a host keeps no second
// copy of a number.
func ApplyMobileEvsSettings(settings *EvsSettings) {
	settings.DiffMaxByteCount = 1024 * 1024
	settings.UploadConcurrency = 2
	settings.PartConcurrency = 2
	settings.MapPartFillByteCount = 1024 * 1024
	settings.MapUploadCount = 2
	settings.MapperMobile = true
	settings.HolderStatementCount = 128
	settings.SubscribeBackground = false
	settings.SubscribeWakesOnly = true
	settings.ReadShareByteCount = 2 * 1024 * 1024
	settings.ReadShareValueByteCount = 256 * 1024
	settings.SearchTextCacheByteCount = 5 * 1024 * 1024
	settings.QueueByteCount = 4 * 1024 * 1024 * 1024
	ApplyNamesCacheEvsSettings(settings, "on this phone")
}

// What a device that keeps a part of the names takes over the desktop daemon's (Q-FILE-8). where is the device in
// words, as a find names it. Exported for a host that runs a phone's class on another leg.
func ApplyNamesCacheEvsSettings(settings *EvsSettings, where string) {
	settings.NamesCacheByteCount = 32 * 1024 * 1024
	settings.NamesCacheWhere = where
	settings.NamesHeldCount = 20_000
}

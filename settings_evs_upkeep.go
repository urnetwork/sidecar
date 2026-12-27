// What the evs work a device does beside its reads and pushes holds itself to: §11.13's full mirrors (evs_mirror.go,
// evs_mirror_host.go), §11.11's daily git-lfs prune (evs_lfs_prune_host.go), the index files pushed beside a record log (record_index.go, evs_index_record_content.go) and
// those of the general repos (repo_index.go, indexer_search.go, evs_index_backfill.go). SidecarSettings names each on
// every leg, and the forwarding leg links no file of them, so they stand here.

package sidecar

import (
	"time"
)

// What a mirror holds itself to: §11.13's status row's ages and §11.9's request bounds.
type EvsMirrorSettings struct {
	// §11.13's status row: a ref counts as mirrored while the mirror holds its head, or lacks only versions younger
	// than this. 1 h. Positive.
	HeadLag time.Duration
	// §11.13's status row: full coverage needs a hash check this recent. 7 days. Positive.
	CheckMaxAge time.Duration
	// §11.9's request bounds, as evs holds a read to them: push records, slots and map parts one read names, 64; the
	// segment ranges one read names, 64, and their bytes, 32 MiB. Positive.
	ReadObjectCount    int
	ReadRangeCount     int
	ReadRangeByteCount int64
	// The missing objects the state names, the rest only counted. 256. Positive.
	MissingNameCount int
	// How long the mirror leaves a segment a version names, and evs did not serve, before it asks for it again. 24 h.
	// Positive.
	CitedAskInterval time.Duration
	// How long after its window, by evs's clock, a drop evs no longer lists is taken as done: evs lists one 30 d after
	// it ends, one cancelled or refused for the repo's life, and every other until it ends. evs is then asked whether
	// its content is gone. 30 days. Positive.
	DropUnlistedAge time.Duration
}

// §11.13's 1 h and 7 days, and the request bounds evs holds a read to.
func DefaultEvsMirrorSettings() *EvsMirrorSettings {
	return &EvsMirrorSettings{
		HeadLag:            1 * time.Hour,
		CheckMaxAge:        7 * 24 * time.Hour,
		ReadObjectCount:    DefaultEvsFormatSettings().ReadMaxPathCount,
		ReadRangeCount:     EvsReadMaxRangeCount,
		ReadRangeByteCount: EvsReadMaxRangeByteCount,
		MissingNameCount:   256,
		CitedAskInterval:   24 * time.Hour,
		DropUnlistedAge:    30 * 24 * time.Hour,
	}
}

// What a mirror host holds itself to.
type EvsMirrorHostSettings struct {
	// Each mirror's own bounds.
	Mirror *EvsMirrorSettings
	// How often the plan is read again. 1 min. Positive.
	PlanInterval time.Duration
	// The longest a mirror goes without a sync, under §11.13's hour. 20 min. Positive.
	SyncInterval time.Duration
	// How long a change waits for those that follow it. 5 s. Positive.
	HintWait time.Duration
	// How often everything held is hashed again, under §11.13's 7 days. 5 days. Positive.
	CheckInterval time.Duration
	// The waits after a failed sync or check, doubling from the first to the second. 1 min and 15 min. Positive.
	RetryMinWait time.Duration
	RetryMaxWait time.Duration
}

// A fresh value each call.
func DefaultEvsMirrorHostSettings() *EvsMirrorHostSettings {
	return &EvsMirrorHostSettings{
		Mirror:        DefaultEvsMirrorSettings(),
		PlanInterval:  1 * time.Minute,
		SyncInterval:  20 * time.Minute,
		HintWait:      5 * time.Second,
		CheckInterval: 5 * 24 * time.Hour,
		RetryMinWait:  1 * time.Minute,
		RetryMaxWait:  15 * time.Minute,
	}
}

// What the daily git-lfs prune holds itself to (§11.11's prune row; evs_lfs_prune_host.go).
type EvsLfsPruneHostSettings struct {
	// How often the mounts and the plan are read again. 1 min. Positive.
	PlanInterval time.Duration
	// The longest `ur status` waits to read which repos with no mount here keep git-lfs objects. 2 s. Positive.
	LookMaxWait time.Duration
	// The day a prune runs once in, counted from the Unix epoch, so a UTC day. 24 h. Positive.
	Period time.Duration
	// When in the day a device's prunes begin: an indexer's at its start and any other device's 12 h in, so an indexer
	// goes first and leaves the others nothing to remove. 0 and 12 h. Each in [0, Period).
	IndexerStart time.Duration `settings:"zero"`
	DeviceStart  time.Duration
	// Each repo's prune begins this much later at most, by the device's and the repo's ids, in whole seconds, so a
	// network's devices do not all begin at once. 12 h. A second or more.
	StartSpan time.Duration
	// The waits after a refused or failed prune, doubling from the first to the second: the first short, since a daemon
	// just started has not heard yet what a prune asks of the platform. 1 min and 4 h. Positive.
	RetryMinWait time.Duration
	RetryMaxWait time.Duration
	// How far this device's clock may be from api's, by api's newest answer, for a prune to run. 5 min. Positive.
	ClockMaxDistance time.Duration
}

// A fresh value each call.
func DefaultEvsLfsPruneHostSettings() *EvsLfsPruneHostSettings {
	return &EvsLfsPruneHostSettings{
		PlanInterval:     1 * time.Minute,
		LookMaxWait:      2 * time.Second,
		Period:           24 * time.Hour,
		IndexerStart:     0,
		DeviceStart:      12 * time.Hour,
		StartSpan:        12 * time.Hour,
		RetryMinWait:     1 * time.Minute,
		RetryMaxWait:     4 * time.Hour,
		ClockMaxDistance: 5 * time.Minute,
	}
}

// What bounds one build of a stream's own index push.
type IndexRecordContentSettings struct {
	// The runs one build folds: 64, a reading, a day's runs of a busy device. Non-positive takes every run at once.
	BuildRunCount int
}

// The defaults, a fresh value each call.
func DefaultIndexRecordContentSettings() *IndexRecordContentSettings {
	return &IndexRecordContentSettings{BuildRunCount: 64}
}

// What the host holds itself to beside SidecarRecordSettings.CardInterval.
type RecordIndexSettings struct {
	// Each build's own bounds.
	Content *IndexRecordContentSettings
	// The runs one log remembers as already begun: 4,096, a reading. Past it all are forgotten, which costs one push at
	// once for each run that goes on. Positive.
	RunCount int
	// How long a start that cannot read the network's state yet waits to look again for the logs it writes: 5 s, a
	// reading. Positive.
	LookInterval time.Duration
	// How long after the CUT that lists a run's card its writer enters it again where the eraser did not: 10 min, as
	// BackfillAge (DESIGN-DETAILS 15.2.9's again row). Non-positive waits for nothing.
	AgainAge time.Duration
	// How long a device that stops, or an app that leaves the foreground, stays to send its record's entries and index files: 3 s,
	// within the few seconds a phone leaves an app that is no longer seen, a reading. What is left waits for the next
	// start, which replays the journal and owes every log a build. Positive.
	FlushTimeout time.Duration
}

// The defaults, a fresh value each call.
func DefaultRecordIndexSettings() *RecordIndexSettings {
	return &RecordIndexSettings{
		Content: DefaultIndexRecordContentSettings(), RunCount: 4096, LookInterval: 5 * time.Second, AgainAge: 10 * time.Minute, FlushTimeout: 3 * time.Second,
	}
}

// The backfiller's own times and counts. The push life is the format's (IndexFormatSettings).
type IndexBackfillSettings struct {
	// How long after its commit a push no rule counts indexed waits before a backfill takes it: 10 min (BackfillAge;
	// §11.14's coverage row), long enough for its committer's own companion push. Non-positive takes every unindexed
	// push at once.
	BackfillAge time.Duration
	// Builds of one backfill, the first included, before it gives up on the refusals it rebuilds after: 8, a reading.
	// Non-positive is one.
	AttemptCount int
	// What one push of a git-mode ref's backfill takes on (indexNamedContent), each a reading; Backfill goes on until
	// nothing is due. The versions of the ref it looks through, 4,096, and the changed paths after which it stops, at the
	// end of a push: 4,096. Non-positive takes all at once.
	BuildVersionCount int
	BuildChangeCount  int
	// The versions past a file-mode ref's names partition at which its manifest is written again though no name changed:
	// 128, half of what a reader looks through (EvsSettings.NamePushCount). Non-positive never does.
	NamesVersionCount int
}

// The backfiller's defaults, a fresh value each call.
func DefaultIndexBackfillSettings() *IndexBackfillSettings {
	return &IndexBackfillSettings{BackfillAge: 10 * time.Minute, AttemptCount: 8, BuildVersionCount: 4096, BuildChangeCount: 4096, NamesVersionCount: 128}
}

// The schedule's own times. The format's limits are IndexFormatSettings'.
type IndexerSearchSettings struct {
	// How often each ref is looked at: 1 min, a reading, §16.10's hint coalescing.
	TickInterval time.Duration
	// Where an indexer serves the repo for search, how long past a bucket's expiry another writer committing to the
	// ref waits before it rolls the bucket itself: 24 h (§11.14's runner row, "a day past the expiry").
	IndexerGrace time.Duration
}

// The schedule's defaults, a fresh value each call.
func DefaultIndexerSearchSettings() *IndexerSearchSettings {
	return &IndexerSearchSettings{TickInterval: time.Minute, IndexerGrace: 24 * time.Hour}
}

// What a repo index host holds itself to beside SidecarSearchSettings.CompanionInterval.
type RepoIndexSettings struct {
	// How often a device with upkeep to do looks whether a hint named one of its repos, 1 min, and how long one that
	// cannot read the network's state yet waits, a reading. Positive.
	TickInterval time.Duration
	// How often a repo is looked at though no hint named it: 1 h, a reading. Positive.
	LookInterval time.Duration
	// How long after it is bound a device begins its upkeep, so a start is not held up: 1 min, a reading. Non-positive
	// begins at once.
	StartWait time.Duration
	// How long a push that committed looks for the files it moved, whose contents a sparse clone may have to fetch: 10 s, a
	// reading. Past it a moved file that also changed counts as a new one. Positive.
	MoveTimeout time.Duration
	// The schedule's own, nil for the defaults.
	Schedule *IndexerSearchSettings
	// The backfills', nil for the defaults.
	Backfill *IndexBackfillSettings
}

// The defaults, a fresh value each call.
func DefaultRepoIndexSettings() *RepoIndexSettings {
	return &RepoIndexSettings{
		TickInterval: time.Minute, LookInterval: time.Hour, StartWait: time.Minute, MoveTimeout: 10 * time.Second,
		Schedule: DefaultIndexerSearchSettings(), Backfill: DefaultIndexBackfillSettings(),
	}
}

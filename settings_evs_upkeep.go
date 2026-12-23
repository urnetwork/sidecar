// What the evs work a device does beside its reads and pushes holds itself to: §11.13's full mirrors (evs_mirror.go,
// evs_mirror_host.go) and the index files pushed beside a record log (record_index.go, evs_index_record_content.go).
// SidecarSettings names both on every leg, and the forwarding leg links no file of either, so they stand here.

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
	// How long a device that stops, or an app that leaves the foreground, stays for the index files its streams owe: 3 s,
	// within the few seconds a phone leaves an app that is no longer seen, a reading. What is left waits for the next
	// start, which owes every log a build. Positive.
	FlushTimeout time.Duration
}

// The defaults, a fresh value each call.
func DefaultRecordIndexSettings() *RecordIndexSettings {
	return &RecordIndexSettings{
		Content: DefaultIndexRecordContentSettings(), RunCount: 4096, LookInterval: 5 * time.Second, FlushTimeout: 3 * time.Second,
	}
}

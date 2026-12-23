// What the evs work a device does beside its reads and pushes holds itself to: §11.13's full mirrors (evs_mirror.go,
// evs_mirror_host.go). SidecarSettings names them on every leg, and the forwarding leg links neither file, so they
// stand here.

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

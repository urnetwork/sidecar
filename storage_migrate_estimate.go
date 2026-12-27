//go:build !ios_extension && !sidecar_http

// The time a move has left (§18.4's EstimateMillis; §11.13.1's inventory row): the bytes of the repos still to copy at
// the rate this run's copies measured. Before the first one ends it is the inventory's estimate, at
// SidecarStorageMigrateSettings.EstimateByteRate, which goes on counting as EstimateSetTime of copying beside what is
// measured. Each step's record holds the time left as it stands after the step.

package sidecar

import (
	"math"
	"time"
)

// What a run's copies moved, and how long they took.
type storageMigratePace struct {
	byteCount int64
	took      time.Duration
}

// Counts one repo's copy, from its first round to the end of its final one.
func (self *storageMigratePace) copied(byteCount int64, took time.Duration) {
	self.byteCount += max(byteCount, 0)
	self.took += max(took, 0)
}

// The bytes a second to reckon with: what was measured, with setTime of copying at setRate beside it.
func (self *storageMigratePace) byteRate(setRate int64, setTime time.Duration) float64 {
	setSeconds := max(setTime, 0).Seconds()
	seconds := self.took.Seconds() + setSeconds
	if seconds <= 0 || self.byteCount == 0 && setSeconds == 0 {
		return float64(setRate)
	}
	return (float64(self.byteCount) + float64(setRate)*setSeconds) / seconds
}

// Whether the repo's next step is the first that reads its bytes: a whole move reads most of them before its cut, and any
// other once the repo has its place.
func (self *storageMigrationRun) copiesNext(repo *SidecarMigrationRepo) bool {
	if self.whole != nil {
		return repo.Step == SidecarMigrationStepNone || repo.Step == SidecarMigrationStepInventoried
	}
	return repo.Step == SidecarMigrationStepPlaced
}

// When the repo's copy began, for the rate it shows, the zero time for one that shows none: a copy that goes on from an
// interrupted run's, or that is made again, finds bytes there already and would read as a far faster one. So the record
// says that it began before it does.
func (self *storageMigrationRun) beginCopy(repo *SidecarMigrationRepo) (time.Time, error) {
	if repo.CopyBegan {
		return time.Time{}, nil
	}
	repo.CopyBegan = true
	if err := self.save(); err != nil {
		return time.Time{}, err
	}
	return self.engine.args.Clock(), nil
}

// Whether the repo's bytes are still to be copied to the destination.
func storageMigrateToCopy(repo *SidecarMigrationRepo) bool {
	switch repo.Step {
	case SidecarMigrationStepFinal, SidecarMigrationStepVerified, SidecarMigrationStepActivated, SidecarMigrationStepMerged:
		return false
	}
	return !repo.Finished() && !repo.canDeliverWithoutSource()
}

// The time left in whole seconds, rounded up: 0 once no repo is left to copy.
func (self *storageMigrationRun) timeLeft() time.Duration {
	left, byteCount := false, int64(0)
	for _, repo := range self.migration.Repos {
		if storageMigrateToCopy(repo) {
			left = true
			byteCount += max(repo.ByteCount, 0)
		}
	}
	if !left {
		return 0
	}
	settings, defaults := self.engine.settings, DefaultSidecarStorageSettings().Migrate
	rate := settings.EstimateByteRate
	if rate <= 0 {
		rate = defaults.EstimateByteRate
	}
	seconds := float64(byteCount)/self.pace.byteRate(rate, settings.EstimateSetTime) + 1
	if float64(math.MaxInt64/int64(time.Second)) <= seconds {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(seconds) * time.Second
}

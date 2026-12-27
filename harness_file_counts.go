//go:build !ios_extension && !sidecar_http

// How a run's work with files reaches its Coverage (DESIGN-COMPUTE §39.21): each find is counted where it was answered,
// and each file opened from the session by the card its views were told (harness_file_event.go). The counts stay in the
// run's file until the run is idle.
package sidecar

import "context"

// A run store that counts a run's work with files: the network's own. A test's may count nothing.
type harnessFileCounter interface {
	CountFind(ctx context.Context, runId Id, found *FileFindResult) error
	CountFile(ctx context.Context, runId Id, action string) error
}

var _ harnessFileCounter = (*RunStore)(nil)
var _ harnessFileCounter = (*harnessSidecarRuns)(nil)

// Counts one find made in the run, by its first result and by whether a link from history served any.
func (self *RunStore) CountFind(ctx context.Context, runId Id, found *FileFindResult) error {
	if found == nil {
		return nil
	}
	return self.countFiles(ctx, runId, func(counts *RunFileCounts) { counts.addFind(found.tier, found.linked) })
}

// Counts what became of a file opened from the run's session, by its card's action. A save that waits for its host is
// counted once it lands.
func (self *RunStore) CountFile(ctx context.Context, runId Id, action string) error {
	field := func(counts *RunFileCounts) *uint64 {
		switch action {
		case HarnessFileOpened:
			return &counts.Opens
		case HarnessFileSaved, HarnessFileCopied:
			return &counts.Saves
		case HarnessFileMerged:
			return &counts.Merges
		case HarnessFileConflict:
			return &counts.Conflicts
		case HarnessFileDraft:
			return &counts.Drafts
		case HarnessFileShared, HarnessFileExported:
			return &counts.Exports
		}
		return nil
	}
	if field(&RunFileCounts{}) == nil {
		return nil
	}
	return self.countFiles(ctx, runId, func(counts *RunFileCounts) { *field(counts)++ })
}

// Counts a find of the run's agent, or of its person in the run's session. A find is answered whether or not it could
// be counted.
func (self *HarnessRun) countFind(ctx context.Context, found *FileFindResult) {
	counter, ok := self.runs.(harnessFileCounter)
	if !ok {
		return
	}
	if err := counter.CountFind(ctx, self.runId, found); err != nil && self.harness != nil {
		self.harness.log.Warningf("[harness]a run's find was not counted: %v", err)
	}
}

// Counts a file's card, and writes the run's coverage again where the run is idle: the person opens most files once an
// agent has answered, and no later idle may come. One of the run's queued writes.
func (self *harnessRecorder) countFile(ctx context.Context, runId Id, run *harnessRecordRun, action string) {
	counter, ok := self.args.Runs.(harnessFileCounter)
	if !ok {
		return
	}
	if err := counter.CountFile(ctx, runId, action); err != nil {
		self.args.Log.Warningf("[harness]a run's file was not counted: %v", err)
		return
	}
	if !run.running && action != HarnessFileWaiting {
		self.writeCoverage(ctx, runId, run)
	}
}

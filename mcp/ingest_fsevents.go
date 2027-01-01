//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.18's v1 filesystem capture (MCP-M6-03; R-MCP-4, D-MCP-5, D-MCP-15): file events narrow a run's scan intervals,
// so attribution sees smaller windows, and each is recorded as a file_event entry, source observed (RECORD.md's row
// 51), its Coverage naming file_events among its sources.
//
// A worktree a run's restore point holds is watched through IngestArgs.WorktreeWatch, the daemon's (cli's fsnotify), once
// however many runs work in it, from the first of them to the end of the last. The watch gathers what changed until the
// worktree is quiet, and reports it together: for each live run on the worktree whose harness names its tool calls
// before they run (Claude Code's and Codex's PreToolUse) and that has none in flight, one scan of the run's point then
// and there. Such a scan's interval holds no edit hook of the run, since none has come since its last scan, so its
// changes are shell or foreign by §16.7's rows and never edit: only an edit hook's hashes make a change the run's edit.
// A run with a tool in flight takes no file-event scan, since the change may be that tool's, which its PostToolUse
// attributes, and a tool that is about to begin waits for a scan under way (RestorePoint.beginScan); a Cursor run takes none, since Cursor names no call before it runs and its afterFileEdit comes after the
// write.
//
//	ignored   what git ignores is neither watched nor recorded, as no scan reads it: a build's output, node_modules
//	unwatched a worktree the daemon can't watch, past Ingest.FileEventDirectoryCount directories or what the computer
//	          has left for a watch, is captured by its runs' hooks alone, its Coverage naming no file_events
//	lost      a watch that lost events is a truncation gap on the worktree's runs. It hides no change from the
//	          attribution: the next scan finds it, in the interval the hooks alone would have given it

package mcp

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// What a change was: FileEventBody's op (RECORD.md's file_event row), format values.
type IngestFileOp uint32

const (
	IngestFileCreate IngestFileOp = 1
	IngestFileWrite  IngestFileOp = 2
	IngestFileDelete IngestFileOp = 3
	IngestFileRename IngestFileOp = 4
)

// One change a watch reports: the path, relative to the worktree's root with / between segments, and what happened.
type IngestFileChange struct {
	Path string
	Op   IngestFileOp
}

// A worktree to watch, and where its watch reports. Changed and Lost are called one at a time, never once stop returned.
type IngestWorktreeWatchArgs struct {
	// The worktree's top level.
	Root string
	// Past this many directories the worktree is not watched: Ingest.FileEventDirectoryCount.
	DirectoryCount int
	// How the changes gather: Ingest.FileEventQuiet and FileEventInterval.
	Quiet    time.Duration
	Interval time.Duration
	// The directories git ignores at or under directory, "" for the whole worktree, each relative to Root with / between
	// segments. None of them is watched, nor anything in them.
	Ignored func(directory string) (map[string]bool, error)
	// What changed since the last call, one change a path.
	Changed func(changes []*IngestFileChange)
	// The watch lost some.
	Lost func()
}

// Watches the worktree at args.Root, every directory under it but git's own, those git ignores and other worktrees',
// until stop. It fails for a worktree it cannot watch whole. The daemon's is cli's, over fsnotify; a test's reports
// what the test says.
type IngestWorktreeWatch func(args *IngestWorktreeWatchArgs) (stop func(), err error)

// Where a watch that gathers nothing reports: each change, and that it lost some.
type IngestFileWatchSink struct {
	Change func(change *IngestFileChange)
	Lost   func()
}

// Watches root and every directory under it but .git, until stop; past directoryCount directories it fails: what a
// person's own folder is followed with (ingest_links.go), the daemon's cli's, over fsnotify.
type IngestFileWatch func(root string, directoryCount int, sink *IngestFileWatchSink) (stop func(), err error)

// One worktree's watch and the runs working in it.
type ingestRootWatch struct {
	// nil for a worktree that isn't watched
	stop func()
	runs []restorePointKey
}

// The file events' state: each watched worktree, by its root.
type ingestFileEvents struct {
	stateLock   sync.Mutex
	rootWatches map[string]*ingestRootWatch
}

// Starts watching the worktree run's point holds, where file events are on, and joins the run to it. The run's lock is
// held.
func (self *Ingest) watchRunRoot(run *ingestRun) {
	if self.worktreeWatch == nil || !self.settings.FileEvents || self.restore == nil || !mcpHarnesses[run.state.Harness].holdsPaths ||
		run.state.EndedMillis != 0 {
		return
	}
	point, ok := self.restore.Point(run.networkId, run.runId)
	if !ok {
		return
	}
	root := point.Root()
	if root == "" {
		return
	}
	key := restorePointKey{networkId: run.networkId, runId: run.runId}
	watch, started := func() (*ingestRootWatch, bool) {
		self.fileEvents.stateLock.Lock()
		defer self.fileEvents.stateLock.Unlock()
		watch, ok := self.fileEvents.rootWatches[root]
		if ok {
			if !slices.Contains(watch.runs, key) {
				watch.runs = append(watch.runs, key)
			}
			return watch, false
		}
		watch = &ingestRootWatch{runs: []restorePointKey{key}}
		self.fileEvents.rootWatches[root] = watch
		return watch, true
	}()
	if !started {
		return
	}
	stop, err := self.worktreeWatch(&IngestWorktreeWatchArgs{
		Root:           root,
		DirectoryCount: self.settings.FileEventDirectoryCount,
		Quiet:          self.settings.FileEventQuiet,
		Interval:       self.settings.FileEventInterval,
		Ignored: func(directory string) (map[string]bool, error) {
			return self.restore.ignoredDirectories(context.Background(), root, directory)
		},
		Changed: func(changes []*IngestFileChange) { self.filesChanged(context.Background(), root, changes) },
		Lost:    func() { self.fileEventsLost(context.Background(), root) },
	})
	if err != nil {
		// the hooks' scans capture the run, as they do in a worktree with no watch
		self.log.Infof("[ingest]a worktree is not watched: %s", err)
		return
	}
	self.fileEvents.stateLock.Lock()
	defer self.fileEvents.stateLock.Unlock()
	watch.stop = stop
}

// Takes a run that ended off its worktree's watch, which stops with the last of them. The run's lock is held.
func (self *Ingest) unwatchRunRoot(run *ingestRun) {
	key := restorePointKey{networkId: run.networkId, runId: run.runId}
	self.fileEvents.stateLock.Lock()
	defer self.fileEvents.stateLock.Unlock()
	for root, watch := range self.fileEvents.rootWatches {
		at := slices.Index(watch.runs, key)
		if at < 0 {
			continue
		}
		watch.runs = slices.Delete(watch.runs, at, at+1)
		if len(watch.runs) == 0 {
			delete(self.fileEvents.rootWatches, root)
			if watch.stop != nil {
				// it waits for a report under way, which may wait for this run's lock
				go watch.stop()
			}
		}
	}
}

// The live runs working in root.
func (self *Ingest) rootRuns(root string) []*ingestRun {
	keys := func() []restorePointKey {
		self.fileEvents.stateLock.Lock()
		defer self.fileEvents.stateLock.Unlock()
		watch, ok := self.fileEvents.rootWatches[root]
		if !ok {
			return nil
		}
		return slices.Clone(watch.runs)
	}()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runs := []*ingestRun{}
	for _, key := range keys {
		if run, ok := self.runs[key]; ok {
			runs = append(runs, run)
		}
	}
	return runs
}

// What changed in root: for each of its runs that names its calls before they run and has none in flight, a scan now,
// its changes captured as a hook's scan's are, and a file_event entry for each reported path the scan found changed.
func (self *Ingest) filesChanged(ctx context.Context, root string, changes []*IngestFileChange) {
	// the apply's own names are no change of the worktree's
	changes = slices.DeleteFunc(slices.Clone(changes), func(change *IngestFileChange) bool { return restoreHiddenPath(change.Path) })
	if len(changes) == 0 {
		return
	}
	for _, run := range self.rootRuns(root) {
		func() {
			run.runLock.Lock()
			defer run.runLock.Unlock()
			defer self.saveRunWithLock(run)
			if run.state.EndedMillis != 0 || self.restore.ToolInFlight(run.networkId, run.runId) {
				return
			}
			redactor, err := self.redactor(run.network)
			if err != nil {
				self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
				return
			}
			scan, err := self.restore.ScanIdle(ctx, run.networkId, run.runId)
			if err != nil {
				self.log.Warningf("[ingest]a file event's scan did not run: %s", err)
				self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapMissedEvent)
				return
			}
			if scan == nil {
				// a tool began since the look above
				return
			}
			sealedAfters := self.captureScanResultWithLock(ctx, run, redactor, scan)
			entryCount := 0
			for _, change := range changes {
				// a path the scan found as it was, or git ignores, is no change
				afterSha256, ok := sealedAfters[change.Path]
				if !ok {
					continue
				}
				if self.settings.FileEventEntryCount <= entryCount {
					self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
					break
				}
				entryCount += 1
				self.appendWithLock(ctx, run, &ingestEntry{
					kind:   sidecar.RecordKindFileEvent,
					source: sidecar.RecordSourceObserved,
					body: &protocol.FileEventBody{
						// as the change row names it, redacted
						Path:   self.cardPathWithLock(ctx, run, redactor, change.Path),
						Op:     uint32(change.Op),
						Millis: self.clock.Now().UnixMilli(),
						// the change row's after: the bytes as sealed, never their own hash (RECORD.md section 5)
						AfterSha256: afterSha256,
					},
					coverageSource: sidecar.RecordCoverageSourceFileEvents,
				})
			}
		}()
		// the scan's change entry moves the run's card (ingest_runcard.go)
		self.deliverCardDues(ctx, run)
	}
}

// A watch lost events: a truncation gap on each of root's runs.
func (self *Ingest) fileEventsLost(ctx context.Context, root string) {
	for _, run := range self.rootRuns(root) {
		self.gap(ctx, run.network, run.networkId, run.runId, sidecar.RecordCoverageGapTruncation)
	}
}

// Stops every watch, at the ingest's close.
func (self *Ingest) stopFileWatches() {
	watches := func() []*ingestRootWatch {
		self.fileEvents.stateLock.Lock()
		defer self.fileEvents.stateLock.Unlock()
		watches := []*ingestRootWatch{}
		for root, watch := range self.fileEvents.rootWatches {
			watches = append(watches, watch)
			delete(self.fileEvents.rootWatches, root)
		}
		return watches
	}()
	for _, watch := range watches {
		if watch.stop != nil {
			watch.stop()
		}
	}
}

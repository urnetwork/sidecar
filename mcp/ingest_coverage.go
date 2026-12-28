//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// §16.7's Coverage (§16.8; RECORD.md sections 4.3 and 6.4; MCP.md's reading 8): at SessionEnd, or after
// Record.CoverageIdleTimeout with no event, the run's coverage entry names its harness, ur's version, the sources
// that fed it (gateway among them where the gateway recorded the run's calls, DESIGN-COMPUTE §24.8), every gap the
// run file counted where it occurred, and first_seq and last_seq, the writer's chain across the run's entries. The run file notes the entry (RunStore.Covered), which starts its retention, and the
// lifecycle's RunEnded fires. A later event re-opens the run, and its next coverage supersedes; idling never clears
// taint (D-MCP-16). M3's exit says coverage names every gap, so none is inferred here: the list is the run file's. A
// run whose file cannot be read yet, as while its network is Locked, is therefore not covered: the idle coverage waits
// another CoverageIdleTimeout, and Close leaves the run to the next start's downtime gap. A file that is missing or does
// not decode is the gap run_file_missing.

package mcp

import (
	"context"
	"errors"
	"slices"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A network whose gateway records model calls as session entries (*sidecar.Sidecar, DESIGN-COMPUTE §24.8): a run it
// recorded in names source gateway in its coverage.
type ingestGatewayNetwork interface {
	SessionGatewayRecorded(runId sidecar.Id) bool
}

// Arms the idle coverage, CoverageIdleTimeout from now, none once the ingest closed. The run's lock is held.
func (self *Ingest) armIdleWithLock(run *ingestRun) {
	if run.idleStop != nil {
		run.idleStop()
		run.idleStop = nil
	}
	if self.closed.Load() {
		return
	}
	run.idleStop = self.clock.AfterFunc(self.record.CoverageIdleTimeout, func() {
		self.idleTick(run)
	})
}

// The idle coverage: nothing when an event came meanwhile, which re-armed it. A run that could not be covered now is
// tried again a CoverageIdleTimeout later, since no other event may come.
func (self *Ingest) idleTick(run *ingestRun) {
	ctx := context.Background()
	// once the lock below is released
	defer self.deliverCardDues(ctx, run)
	run.runLock.Lock()
	defer run.runLock.Unlock()
	defer self.saveRunWithLock(run)
	if run.state.Covered {
		if run.answerDue {
			self.sealAnswerWithLock(ctx, run)
		}
		return
	}
	now := self.clock.Now().UnixMilli()
	if now-run.state.LastActivityMillis < self.record.CoverageIdleTimeout.Milliseconds() {
		return
	}
	redactor, err := self.redactor(run.network)
	if err != nil {
		self.armIdleWithLock(run)
		return
	}
	self.tailTranscriptWithLock(ctx, run, redactor)
	if !self.coverWithLock(ctx, run, redactor) {
		self.armIdleWithLock(run)
	}
}

// Seals the run's coverage entry and ends the run, answering whether it did: a run whose entry did not seal has not
// ended, and idling tries again. While a capture of the run is still to come after its hook's answer there is none: an
// entry that reads complete would hide that event's loss. From here to the run's next open state its hooks wait for
// their entries (hook_follow.go). The run's lock is held.
func (self *Ingest) coverWithLock(ctx context.Context, run *ingestRun, redactor *sidecar.Redactor) bool {
	if !self.server.hooks.followers.noteCovered(restorePointKey{networkId: run.networkId, runId: run.runId}, run.isFollowing) {
		return false
	}
	state := run.state
	file, err := self.coverageFileWithLock(run)
	if err != nil {
		self.log.Warningf("[ingest]a run is not covered yet: %s", err)
		return false
	}
	// the events of a session that none followed after the unlock
	self.takeLockedGapsWithLock(ctx, run, file.SessionIds...)
	self.stopWaitsWithLock(run)
	if self.restore != nil {
		if _, ok := self.restore.Point(run.networkId, run.runId); ok {
			// the last changes, which no hook followed
			if scan, err := self.restore.Scan(ctx, run.networkId, run.runId); err == nil && scan != nil {
				self.captureScanResultWithLock(ctx, run, redactor, scan)
			}
		}
	}
	self.answers.followWithLock(self, run)
	endedMillis := self.clock.Now().UnixMilli()
	if !self.sealCoverageWithLock(ctx, run) {
		self.stopCardWithLock(run)
		return false
	}
	state.Covered, state.EndedMillis = true, endedMillis
	// the coverage entry that ends the run: its card is due at once (ingest_runcard.go)
	self.noteCardEndWithLock(run)
	if self.lifecycle != nil && state.Started {
		self.lifecycle.RunEnded(ctx, run.networkId, run.runId)
	}
	return true
}

// Opens a covered run again, for what its harness does after an idle end: it is live to every reader of its state, as
// its tools and its telemetry, until its next coverage, which counts every answer. The run's lock is held.
func (self *Ingest) reopenWithLock(run *ingestRun) {
	run.state.Covered, run.state.EndedMillis = false, 0
	run.answerDue = false
	run.dirty = true
}

// Has the coverage of a run name events that no daemon took, which its file counts by now (hook_note.go): a live run's
// next one does, an ended run's is sealed again, and a run this process has not met, as one no event of which was taken,
// is covered once it idles.
func (self *Ingest) noteMissed(ctx context.Context, missed *HookMissed) error {
	run, err := self.runFor(ctx, missed.Network, missed.NetworkId, missed.RunId)
	if err != nil {
		return err
	}
	if self.restore != nil {
		self.restore.NoteGap(missed.NetworkId, missed.RunId)
	}
	run.runLock.Lock()
	defer run.runLock.Unlock()
	defer self.saveRunWithLock(run)
	if run.state.Harness == "" {
		run.state.Harness, run.state.SessionId = missed.Harness, missed.SessionId
	}
	if run.state.Covered {
		self.sealAnswerWithLock(ctx, run)
	} else if run.idleStop == nil {
		self.armIdleWithLock(run)
	}
	return nil
}

// The run's file, for the gaps its coverage names. One that is missing or does not decode has lost them, which is a gap
// itself; an error is a file no one can read now, as while the network is Locked, whose gaps wait for it.
func (self *Ingest) coverageFileWithLock(run *ingestRun) (*sidecar.RunFile, error) {
	runs, err := run.network.Runs()
	if err != nil {
		return nil, err
	}
	file, err := runs.Get(run.runId)
	if errors.Is(err, sidecar.ErrSidecarStoreAbsent) || errors.Is(err, sidecar.ErrSidecarStoreFailed) {
		return &sidecar.RunFile{RunId: run.runId, Gaps: []string{sidecar.RecordCoverageGapRunFileMissing}}, nil
	}
	return file, err
}

// Seals a coverage entry of the run as it stands, answering whether it sealed. The run's lock is held.
func (self *Ingest) sealCoverageWithLock(ctx context.Context, run *ingestRun) bool {
	state := run.state
	held := self.takeHeldGapsWithLock(ctx, run)
	file, err := self.coverageFileWithLock(run)
	if err != nil {
		return false
	}
	gaps, files := slices.Clone(file.Gaps), file.Files.Coverage()
	for i, gap := range gaps {
		if _, _, ok := sidecar.RecordCoverageGapParse(gap); !ok {
			// a code this build does not name: kept out, since the body refuses it
			gaps[i] = ""
		}
	}
	gaps = slices.DeleteFunc(gaps, func(gap string) bool { return gap == "" })
	// those the file does not take, which the entry names all the same
	gaps = sidecar.RecordCoverageGapsAdd(gaps, held)
	sources := slices.Clone(state.Sources)
	if gateway, ok := run.network.(ingestGatewayNetwork); ok && gateway.SessionGatewayRecorded(run.runId) &&
		!slices.Contains(sources, sidecar.RecordCoverageSourceGateway) {
		// the gateway recorded the run's model calls as session entries (DESIGN-COMPUTE §24.8's coverage row)
		sources = append(sources, sidecar.RecordCoverageSourceGateway)
	}
	slices.Sort(sources)
	runId := run.runId
	now := self.clock.Now().UnixMilli()
	run.dirty = true
	self.unwatchRunRoot(run)
	// the range the entry names, before the entry itself extends it
	firstSeq, lastSeq := state.FirstSeq, state.LastSeq
	covered := self.appendWithLock(ctx, run, &ingestEntry{
		kind:   sidecar.RecordKindCoverage,
		source: sidecar.RecordSourceObserved,
		body: &protocol.Coverage{
			RunId:        runId[:],
			Harness:      state.Harness,
			Version:      self.server.settings.Version,
			Sources:      sources,
			Gaps:         gaps,
			Files:        files,
			Private:      ingestPrivateCounts(run),
			RulesVersion: sidecar.ScrubRulesVersion,
			FirstSeq:     firstSeq,
			LastSeq:      lastSeq,
		},
	})
	if !covered {
		// retention runs from an entry the record holds
		return false
	}
	if runs, err := run.network.Runs(); err == nil {
		if err := runs.Covered(ctx, run.runId, firstSeq, lastSeq, now); err != nil {
			self.log.Warningf("[ingest]a run's coverage was not noted: %s", err)
		}
	}
	return true
}

// Stops every run's timers without covering it: a test's stand-in for a process ending, after which the state on
// disk is what the next start reads.
func (self *Ingest) detach() {
	self.answers.close()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, run := range self.runs {
		run.runLock.Lock()
		self.stopWaitsWithLock(run)
		self.stopCardWithLock(run)
		run.runLock.Unlock()
	}
}

// Stops the run's idle coverage and its periodic tail. The run's lock is held.
func (self *Ingest) stopWaitsWithLock(run *ingestRun) {
	if run.idleStop != nil {
		run.idleStop()
		run.idleStop = nil
	}
	if run.tailStop != nil {
		run.tailStop()
		run.tailStop = nil
	}
}

// Ends every live run now: what the daemon calls at shutdown, so each run's coverage is sealed rather than left to
// the next start's downtime gap. No run waits past it, one whose network answers no more included, since a wait holds
// the network's Sidecar until it is due.
func (self *Ingest) Close(ctx context.Context) {
	// before any run's lock, so an event at work arms its wait before this stops it, or none
	self.closed.Store(true)
	self.answers.close()
	self.stopFileWatches()
	// the captures that follow their hooks' answers come before the coverage that counts them. A run with one that did
	// not end in time is left open, for its next start to count the downtime
	followers := &self.server.hooks.followers
	if err := followers.waitAll(ctx); err != nil {
		self.log.Warningf("[ingest]a hook's capture had not ended at the close: %s", err)
	}
	runs := func() []*ingestRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		runs := []*ingestRun{}
		for _, run := range self.runs {
			runs = append(runs, run)
		}
		return runs
	}()
	for _, run := range runs {
		if followers.isFollowing(restorePointKey{networkId: run.networkId, runId: run.runId}) {
			continue
		}
		func() {
			run.runLock.Lock()
			defer run.runLock.Unlock()
			defer self.saveRunWithLock(run)
			self.stopWaitsWithLock(run)
			if run.state.Covered {
				return
			}
			redactor, err := self.redactor(run.network)
			if err != nil {
				self.stopCardWithLock(run)
				return
			}
			self.tailTranscriptWithLock(ctx, run, redactor)
			if !self.coverWithLock(ctx, run, redactor) {
				self.stopCardWithLock(run)
			}
		}()
		self.deliverCardDues(ctx, run)
	}
}

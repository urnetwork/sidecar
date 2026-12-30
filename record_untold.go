// The runs of this device of which the store was told nothing, on every leg (DESIGN-COMPUTE 7.10, owner decision 1696). A chat that began
// without a network is one. No other device can know of it, so after its app was killed it goes on here without asking anybody
// (harness_untold.go).
//
//	noted  a note untold-runs/<run_id> in the record component's sealed directory, written as the run's first look at its claim gets no
//	       answer, before anything of the run is on record
//	told   the note is taken away, durably, before the first request that says anything of the run: its claim (sessionClaimVault.write),
//	       or a push or deposit with an entry of it, whoever sends it (tellPlan). So where the note stands nothing of the run was ever
//	       sent, however the process ended, and a run whose request got no answer counts as told
//	asked  such a push first asks the store for what says nothing of the run. Without an answer the note stays and nothing goes, so that
//	       the attempts of a device without a network cost no run its note
//
// The card of a run's agent is written after its claim (harness_late_card.go), and a request's notice after its entry
// (record_approval_notice.go), so neither has a step of its own here. While the notes don't read, or one can't be taken away, nothing that
// may tell of a run goes. Safe for concurrent use.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// The notes' format values: one file a run, whose name says it all.
const (
	recordUntoldDirectory = "untold-runs"
	recordUntoldNote      = "1"
)

// See the file header. A nil one notes nothing.
type recordUntoldRuns struct {
	chain *RecordChainStore

	// Held over the notes' files and over what is read of a run while its note stands. Taken after the writer's pumpLock and before its
	// drainLock.
	lock sync.Mutex
	// nil until the notes were read
	runIds map[Id]bool
}

// The note of a run.
func recordUntoldName(runId Id) string {
	return recordUntoldDirectory + "/" + recordChainIdText(runId)
}

// Reads the notes once. A name that no run could have ends it, since the run it stood for would then count as told.
func (self *recordUntoldRuns) loadWithLock() error {
	if self.runIds != nil {
		return nil
	}
	entries, err := self.chain.store.List(recordUntoldDirectory + "/")
	if err != nil {
		return err
	}
	runIds := map[Id]bool{}
	for _, entry := range entries {
		text := strings.TrimPrefix(entry.Name, recordUntoldDirectory+"/")
		runId, err := hex.DecodeString(text)
		if err != nil || len(runId) != len(Id{}) || recordChainIdText(Id(runId)) != text {
			return fmt.Errorf("%w: a note of %s named %q", ErrRecordChainCorrupt, recordUntoldDirectory, text)
		}
		runIds[Id(runId)] = true
	}
	self.runIds = runIds
	return nil
}

// Notes a run that begins, of which nothing went anywhere yet, durable when this returns nil.
func (self *recordUntoldRuns) note(runId Id) error {
	if self == nil {
		return nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil || self.runIds[runId] {
		return err
	}
	// also where the write fails, since the note may stand all the same and has to be taken away then
	self.runIds[runId] = true
	return self.chain.writeFile(recordUntoldName(runId), []byte(recordUntoldNote))
}

// Takes the runs' notes away, durable when this returns nil. Called before anything says anything of them, and for a run that is over.
func (self *recordUntoldRuns) tell(runIds ...Id) error {
	if self == nil {
		return nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return err
	}
	names := []string{}
	for _, runId := range runIds {
		if self.runIds[runId] {
			names = append(names, recordUntoldName(runId))
		}
	}
	if len(names) == 0 {
		return nil
	}
	if err := self.chain.removeFiles(names...); err != nil {
		return err
	}
	for _, runId := range runIds {
		delete(self.runIds, runId)
	}
	return nil
}

// Whether any run's note stands, which is so on no device that has its network.
func (self *recordUntoldRuns) isAny() (bool, error) {
	if self == nil {
		return false, nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	err := self.loadWithLock()
	return 0 < len(self.runIds), err
}

// Those of runIds whose notes stand.
func (self *recordUntoldRuns) among(runIds []Id) ([]Id, error) {
	if self == nil {
		return nil, nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(slices.Clone(runIds), func(runId Id) bool { return !self.runIds[runId] }), nil
}

// Runs read while the run's note stands, which it does until read returns, so that nothing of the run leaves this device meanwhile. False,
// with nothing read, for any other run.
func (self *recordUntoldRuns) read(runId Id, read func() error) (bool, error) {
	if self == nil {
		return false, nil
	}
	self.lock.Lock()
	defer self.lock.Unlock()
	if err := self.loadWithLock(); err != nil || !self.runIds[runId] {
		return false, err
	}
	return true, read()
}

// Has the runs that plan would be the first to tell of told, once the store has answered (the file header's asked row).
func (self *recordWriter) tellPlan(ctx context.Context, plan *recordPushPlan) error {
	if isAny, err := self.untold.isAny(); err != nil || !isAny {
		return err
	}
	runIds, err := self.untold.among(self.runIdsOf(plan))
	if err != nil || len(runIds) == 0 {
		return err
	}
	asked, answers := withStoreAnswers(ctx)
	if _, err := self.boundStreams().Streams(asked, plan.LogId); err != nil &&
		(ctx.Err() != nil || errors.Is(err, ErrRecordStreamsUnavailable) || storeMayBeSilent(asked, answers, err)) {
		return err
	}
	return self.untold.tell(runIds...)
}

// The runs that plan's own entries are of.
func (self *recordWriter) runIdsOf(plan *recordPushPlan) []Id {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	entries := self.queueWithLock(plan.LogId).planSeqEntries
	runIds := []Id{}
	for _, seq := range plan.ownSeqs() {
		entry := entries[seq]
		if entry == nil {
			continue
		}
		// the journal takes no entry whose header doesn't read (decodeJournal)
		if header, err := entry.Header(); err == nil && len(header.Header.GetRunId()) == len(Id{}) {
			if runId := Id(header.Header.GetRunId()); !slices.Contains(runIds, runId) {
				runIds = append(runIds, runId)
			}
		}
	}
	return runIds
}

//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// An attached run's private counts (DESIGN-COMPUTE §37.22; sidecar's record_run_private.go): what its capture met of
// the person's secrets, in each coverage entry it seals. The person decides most new values once a run has ended, so an
// answer seals the run's coverage again, with nothing else of its end done twice.

package mcp

import (
	"context"
	"slices"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A network that counts what its runs met of its person's secrets (*sidecar.Sidecar).
type ingestPrivateNetwork interface {
	RunPrivateCounts(runId sidecar.Id) *sidecar.RunPrivateCounts
	WatchPrivateCounts(answered func(runIds []sidecar.Id)) (follow func(), end func())
}

var _ ingestPrivateNetwork = (*sidecar.Sidecar)(nil)

// The run's counts as its coverage holds them, nil where its network counts none.
func ingestPrivateCounts(run *ingestRun) *protocol.PrivateCounts {
	network, ok := run.network.(ingestPrivateNetwork)
	if !ok {
		return nil
	}
	return network.RunPrivateCounts(run.runId).Coverage()
}

// One network's answers.
type ingestAnswerWatch struct {
	follow func()
	end    func()
}

// The answers ingest follows, by network. The zero value follows none. Safe for concurrent use.
type ingestAnswers struct {
	stateLock sync.Mutex
	watches   map[sidecar.Id]*ingestAnswerWatch
	closed    bool
}

// Follows the answers of the run's network, whose covered runs ingest then covers again. Called with the run's lock held.
func (self *ingestAnswers) followWithLock(ingest *Ingest, run *ingestRun) {
	network, ok := run.network.(ingestPrivateNetwork)
	if !ok {
		return
	}
	networkId := run.networkId
	watch := func() *ingestAnswerWatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil
		}
		watch := self.watches[networkId]
		if watch == nil {
			watch = &ingestAnswerWatch{}
			watch.follow, watch.end = network.WatchPrivateCounts(func(runIds []sidecar.Id) {
				ingest.answered(context.Background(), networkId, runIds)
			})
			if self.watches == nil {
				self.watches = map[sidecar.Id]*ingestAnswerWatch{}
			}
			self.watches[networkId] = watch
		}
		return watch
	}()
	if watch != nil {
		watch.follow()
	}
}

// Follows nothing more.
func (self *ingestAnswers) close() {
	watches := func() map[sidecar.Id]*ingestAnswerWatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		watches := self.watches
		self.watches, self.closed = nil, true
		return watches
	}()
	for _, watch := range watches {
		watch.end()
	}
}

// Seals the coverage of each ended run of runIds again. A run at work counts the answer when it ends, and one whose
// entry does not seal now, as while its file is Locked, is tried again as idle runs are.
func (self *Ingest) answered(ctx context.Context, networkId sidecar.Id, runIds []sidecar.Id) {
	runs := func() []*ingestRun {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		runs := []*ingestRun{}
		for _, run := range self.runs {
			if run.networkId == networkId && slices.Contains(runIds, run.runId) {
				runs = append(runs, run)
			}
		}
		return runs
	}()
	for _, run := range runs {
		func() {
			run.runLock.Lock()
			defer run.runLock.Unlock()
			defer self.saveRunWithLock(run)
			if run.state.Covered {
				self.sealAnswerWithLock(ctx, run)
			}
		}()
	}
}

// Seals the ended run's coverage again, or leaves it due. The run's lock is held.
func (self *Ingest) sealAnswerWithLock(ctx context.Context, run *ingestRun) {
	run.answerDue = !self.sealCoverageWithLock(ctx, run)
	if run.answerDue {
		self.armIdleWithLock(run)
	}
}

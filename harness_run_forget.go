//go:build !ios_extension && !sidecar_http

// Freeing a closed run's memory (DESIGN-COMPUTE §53.3, D-MANY-6): its nodes, its recorder state and its session journal
// state. All of it is a copy of what the record and the state files hold.
//
//	path      a run that continues another holds the other's nodes on its own path from its start, so the other can close
//	          and be freed first
//	adoption  a path read from the record is held while its continuation starts, then only by the run that started
//	resume    a reopened run reads its nodes back from the record, and its recorder state from the same read
//	late      a node journaled after its run closed is durable as any other, and its memory is freed again

package sidecar

import (
	"cmp"
	"context"
	"maps"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// A journal that frees a closed run's memory.
type harnessRunForgetter interface {
	forget(runId Id)
}

var (
	_ harnessRunForgetter = (*harnessSessionJournal)(nil)
	_ harnessRunResumer   = (*harnessSessionJournal)(nil)
)

// The run of runId, made at its first sight.
func (self *harnessSessionJournal) runWithLock(runId Id) *harnessSessionRun {
	sessionRun, ok := self.runs[runId]
	if !ok {
		sessionRun = &harnessSessionRun{keyNodes: map[string]*harnessSessionNode{}}
		self.runs[runId] = sessionRun
	}
	return sessionRun
}

// Holds the path a continuation's root hangs from. A parent no longer held leaves the root's render refused.
func (self *harnessSessionJournal) inheritWithLock(sessionRun *harnessSessionRun, root *HarnessJournalNode) {
	parentKey, _ := root.Entry.ParentId()
	path, err := self.pathWithLock(*root.ParentRunId, parentKey)
	if err != nil {
		return
	}
	sessionRun.inherited = harnessInheritedNodes(path)
}

// A path's nodes by key.
func harnessInheritedNodes(path []*harnessSessionNode) map[string]*harnessSessionNode {
	inherited := make(map[string]*harnessSessionNode, len(path))
	for _, node := range path {
		inherited[node.node.Entry.Id()] = node
	}
	return inherited
}

// Frees a closed run's nodes and its recorder and session journal state. A continuation still starting from the run
// keeps its nodes until release.
func (self *harnessSessionJournal) forget(runId Id) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if sessionRun, ok := self.runs[runId]; ok {
			sessionRun.open = false
			self.freeWithLock(runId, sessionRun)
		}
	}()
	if self.recorder != nil {
		self.recorder.forget(runId)
	}
	self.releaseState(runId)
}

// Frees sessionRun once it is closed and no continuation is starting from it.
func (self *harnessSessionJournal) freeWithLock(runId Id, sessionRun *harnessSessionRun) {
	if !sessionRun.open && sessionRun.adoptionCount == 0 {
		delete(self.runs, runId)
	}
}

// Frees the runs' state in the session journal, where its store keeps any in memory.
func (self *harnessSessionJournal) releaseState(runIds ...Id) {
	store, err := self.store()
	if err != nil {
		return
	}
	if releaser, ok := store.(interface{ release(runId Id) }); ok {
		for _, runId := range runIds {
			releaser.release(runId)
		}
	}
}

// The runs a path crosses.
func sessionContinueRunIds(path []*sessionContinueNode) []Id {
	runIds := map[Id]bool{}
	for _, node := range path {
		runIds[node.runId] = true
	}
	return slices.SortedFunc(maps.Keys(runIds), func(a Id, b Id) int { return cmp.Compare(a.String(), b.String()) })
}

// Ends an adoption: the path's runs that are not open here are freed, unless another continuation is starting from them.
func (self *harnessSessionJournal) releaseAdopted(path []*sessionContinueNode) {
	freed := []Id{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, runId := range sessionContinueRunIds(path) {
			sessionRun, ok := self.runs[runId]
			if !ok || sessionRun.adoptionCount == 0 {
				continue
			}
			sessionRun.adoptionCount -= 1
			self.freeWithLock(runId, sessionRun)
			if self.runs[runId] == nil {
				freed = append(freed, runId)
			}
		}
	}()
	self.releaseState(freed...)
}

// Frees a closed run's recorder state once its queue is recorded.
func (self *harnessRecorder) forget(runId Id) {
	for {
		self.wait(context.Background(), runId)
		freed := func() bool {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			run, ok := self.runs[runId]
			if ok && !run.queue.idle() {
				return false
			}
			delete(self.runs, runId)
			return true
		}()
		if freed {
			return
		}
	}
}

// Frees the memory of a run whose agent closed or never opened. A run an open agent holds is kept.
func (self *Harness) forgetRun(runId Id) {
	forgetter, ok := self.journal.(harnessRunForgetter)
	if !ok {
		return
	}
	open := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for _, agent := range self.agents {
			if agent.run != nil && agent.run.Id() == runId {
				return true
			}
		}
		return false
	}()
	if !open {
		forgetter.forget(runId)
	}
}

// Frees the closed agent's run. A node the agent journals from here on is freed as soon as it is journaled.
func (self *harnessAgent) forgetRun() {
	if self.run == nil {
		return
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.runForgotten = true
	}()
	self.harness.forgetRun(self.run.Id())
}

// Journals a node of the agent's run, durable when it returns.
func (self *harnessAgent) appendNode(ctx context.Context, node *HarnessJournalNode) error {
	// A caller may supply an existing entry, whose id must stay as recorded.
	if node != nil && node.Entry != nil {
		self.entryIds.reserve(node.Entry.Id())
	}
	err := self.harness.journal.Journal(ctx, node)
	forgotten := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.runForgotten
	}()
	if forgotten {
		self.harness.forgetRun(node.RunId)
	}
	return err
}

// What a run's record holds of the recorder's own state, for a run reopened from it.
type harnessRecordedRun struct {
	// this device's model calls in the run, in the record's order
	calls []*protocol.ModelCallBody
	// the run's entries' chain positions
	firstSeq uint64
	lastSeq  uint64
}

// What view holds of the run's entries sidecarId wrote.
func newHarnessRecordedRun(view *SessionRunView, sidecarId Id) *harnessRecordedRun {
	recorded := &harnessRecordedRun{}
	cover := func(seq uint64) {
		if seq == 0 {
			return
		}
		if recorded.firstSeq == 0 || seq < recorded.firstSeq {
			recorded.firstSeq = seq
		}
		recorded.lastSeq = max(recorded.lastSeq, seq)
	}
	for _, node := range view.Nodes {
		if node.WriterSidecarId == sidecarId && !node.unnumbered {
			cover(node.Seq)
		}
	}
	for _, call := range view.Calls {
		if call.WriterSidecarId != sidecarId {
			continue
		}
		if !call.unnumbered {
			cover(call.Seq)
		}
		if call.Body != nil {
			recorded.calls = append(recorded.calls, call.Body)
		}
	}
	return recorded
}

// A run reader that also answers the recorder's part of what it read.
type harnessRecordedRunReader interface {
	recordedRun(ctx context.Context, runId Id) ([]*HarnessJournalNode, *harnessRecordedRun, error)
}

var _ harnessRecordedRunReader = (*harnessSidecarRunReader)(nil)

// The run's nodes, and the recorder's part of its record where the reader answers it.
func (self *Harness) recordedRun(ctx context.Context, runId Id) ([]*HarnessJournalNode, *harnessRecordedRun, error) {
	if err := self.sendRun(ctx, runId); err != nil {
		return nil, nil, err
	}
	if reader, ok := self.runReader.(harnessRecordedRunReader); ok {
		return reader.recordedRun(ctx, runId)
	}
	nodes, err := self.runReader.Nodes(ctx, runId)
	return nodes, nil, err
}

// A journal whose recorder goes on from what is recorded of a reopened run.
type harnessRunResumer interface {
	resumed(runId Id, agentId Id, model string, nodes []*HarnessJournalNode, recorded *harnessRecordedRun)
}

// Takes back the recorder state of a run reopened on model, so its cost and coverage go on from what is recorded and
// its first prompt is not told as a new run's.
func (self *harnessSessionJournal) resumed(runId Id, agentId Id, model string, nodes []*HarnessJournalNode, recorded *harnessRecordedRun) {
	if self.recorder == nil || recorded == nil {
		return
	}
	run := newHarnessRecordRun(agentId, self.recorder.queueEntryCount())
	run.model = model
	run.firstSeq, run.lastSeq = recorded.firstSeq, recorded.lastSeq
	for _, node := range nodes {
		if node == nil || node.Entry == nil {
			continue
		}
		if message := node.Entry.Message(); message != nil && message.Role() == HarnessPiRoleUser {
			run.addPrompt(self.recorder.redact(runId, harnessRecordRedactPlacePrompt, message.Text()), DefaultRecordBodySettings().ContextPromptByteCount, self.recorder.cut)
		}
	}
	for _, call := range recorded.calls {
		run.cost.AddCall(call, self.recorder.args.Cost)
	}
	// a call is recorded only after its run's first context entry
	run.started = 0 < len(recorded.calls)
	self.recorder.stateLock.Lock()
	defer self.recorder.stateLock.Unlock()
	self.recorder.runs[runId] = run
}

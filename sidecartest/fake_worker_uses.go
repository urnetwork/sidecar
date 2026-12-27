// A fake of what says when a member's page Workers last ran (sidecar.SidecarWorkerUseView, §7.10's stale row), which the
// clients' gkm client answers for real from the Workers' ReaderKeys: each Worker's last use, which a test may set again
// between an act's decision and a statement's post, judged on a calendar of the test's own.

package sidecartest

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// How long after its last use the fake calls a Worker stale: stale_leaf_days' default.
const FakeWorkerStaleAfter = 90 * 24 * time.Hour

// The fake. Construct with NewFakeWorkerUses.
type FakeWorkerUses struct {
	clock     sidecar.Clock
	stateLock sync.Mutex
	uses      map[sidecar.Id]time.Time
	err       error
	// run before each answer, outside the lock: a schedule's step between a decision and its re-check
	beforeAnswer func()
}

var _ sidecar.SidecarWorkerUseView = (*FakeWorkerUses)(nil)

// Knows of no Worker's use, and judges by clock.
func NewFakeWorkerUses(clock sidecar.Clock) *FakeWorkerUses {
	return &FakeWorkerUses{clock: clock, uses: map[sidecar.Id]time.Time{}}
}

// Sets when workerId last ran.
func (self *FakeWorkerUses) SetUse(workerId sidecar.Id, lastChange time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.uses[workerId] = lastChange
}

// Answers err from now on; nil answers again.
func (self *FakeWorkerUses) SetErr(err error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.err = err
}

// Runs step before each answer; nil removes it.
func (self *FakeWorkerUses) SetBeforeAnswer(step func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.beforeAnswer = step
}

// See sidecar.SidecarWorkerUseView.
func (self *FakeWorkerUses) WorkerUses(ctx context.Context, workerIds []sidecar.Id) ([]*sidecar.SidecarWorkerUse, error) {
	step := func() func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.beforeAnswer
	}()
	if step != nil {
		step()
	}
	now := self.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.err != nil {
		return nil, self.err
	}
	uses := []*sidecar.SidecarWorkerUse{}
	for _, workerId := range workerIds {
		if lastChange, ok := self.uses[workerId]; ok {
			uses = append(uses, &sidecar.SidecarWorkerUse{
				WorkerId: workerId, LastChange: lastChange, Stale: FakeWorkerStaleAfter <= now.Sub(lastChange),
				StaleDays: int64(FakeWorkerStaleAfter / (24 * time.Hour)),
			})
		}
	}
	return uses, nil
}

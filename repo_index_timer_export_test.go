//go:build !ios_extension && !sidecar_http

// A device's index host running by itself on a world's moving clock (repo_index_timer_test.go).

package sidecar

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The clock the host waits on, which counts the waits it begins: the host has done a step by then, and its next timer is
// set.
type repoIndexStepClock struct {
	Clock

	stateLock sync.Mutex
	stepCount int
	// closed and replaced at each step
	stepped chan struct{}
}

// Counts the wait, and says so to a test that waits for one.
func (self *repoIndexStepClock) AfterAt(at time.Time) <-chan time.Time {
	fired := ClockAfterAt(self.Clock, at)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.stepCount++
	close(self.stepped)
	self.stepped = make(chan struct{})
	return fired
}

// Waits as the clock below does, uncounted.
func (self *repoIndexStepClock) AfterFuncAt(at time.Time, function func()) (stop func() bool) {
	return ClockAfterFuncAt(self.Clock, at, function)
}

// The steps done, and a channel that closes at the next.
func (self *repoIndexStepClock) steps() (int, chan struct{}) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.stepCount, self.stepped
}

// A host that runs until its test ends, with the times a person's device has. It hears of no push, as a device that
// another's pushes reach.
type RepoIndexRunForTest struct {
	*RepoIndexForTest
	clock *repoIndexStepClock
}

// The host of the device sidecarId on client, a desktop's or a phone's, started now and past its first step. mayMerge is
// asked at every step.
func RunRepoIndexForTest(t *testing.T, client *EvsClient, sidecarId Id, repoId Id, desktop bool, mayMerge func() bool) *RepoIndexRunForTest {
	t.Helper()
	no := func() bool { return false }
	clock := &repoIndexStepClock{Clock: client.clock, stepped: make(chan struct{})}
	host, err := newRepoIndexHost(&repoIndexArgs{
		client: client, self: func() Id { return sidecarId }, repos: func() ([]Id, bool) { return []Id{repoId}, true },
		admits: func() bool { return true }, mayMerge: mayMerge, desktop: func() bool { return desktop }, indexer: no,
		indexerServes: func(Id) bool { return false }, search: DefaultSidecarSettings().Search, settings: DefaultRepoIndexSettings(), clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	go host.Run(ctx)
	t.Cleanup(func() {
		cancel()
		<-host.done
	})
	running := &RepoIndexRunForTest{RepoIndexForTest: &RepoIndexForTest{host: host, client: client, repoId: repoId}, clock: clock}
	running.await(t, "begin", func(stepCount int, repo *repoIndexRepo) bool { return 0 < stepCount })
	return running
}

// Whether the host has looked at the repo. Its first look is due a while after its start.
func (self *RepoIndexRunForTest) Looked() bool {
	self.host.stateLock.Lock()
	defer self.host.stateLock.Unlock()
	repo := self.host.repos[self.repoId]
	return repo != nil && !repo.lookAt.Equal(self.host.startedAt.Add(self.host.settings.StartWait))
}

// Does act, which moves the clock past the host's next timer, and returns once the host has done the step that was due.
func (self *RepoIndexRunForTest) AwaitStep(t *testing.T, act func()) {
	t.Helper()
	before, _ := self.clock.steps()
	act()
	self.await(t, "take a step", func(stepCount int, repo *repoIndexRepo) bool { return before < stepCount })
}

// Does act, which moves the clock, and returns once the host has looked at the repo since.
func (self *RepoIndexRunForTest) AwaitLook(t *testing.T, act func()) {
	t.Helper()
	// a look that ended puts the next one a whole interval past its end, and act moves the clock, so a look since puts it
	// past next. The look before may have ended at this very reading of a clock that moves in steps: its next one is at next
	next := self.client.clock.Now().Add(self.host.settings.LookInterval)
	act()
	self.await(t, "look at the repo", func(stepCount int, repo *repoIndexRepo) bool { return repo.lookAt.After(next) })
}

// Has evs tell the device that the ref reached version, does act, which moves the clock, and returns once the host took
// the hint in.
func (self *RepoIndexRunForTest) AwaitHint(t *testing.T, refName []byte, version uint64, act func()) {
	t.Helper()
	refId, err := self.Repo().RefIdOf(t.Context(), refName)
	if err != nil {
		t.Fatal(err)
	}
	delta, err := proto.Marshal(&protocol.EvsHeadChanged{RefId: refId.Bytes(), Version: version})
	if err != nil {
		t.Fatal(err)
	}
	self.client.ReceiveHint(self.repoId, version, delta)
	hinted := self.client.hintedThrough(self.repoId)
	act()
	self.await(t, "take the hint in", func(stepCount int, repo *repoIndexRepo) bool { return repo.hinted == hinted })
}

// Waits until done, asked after each step of the host.
func (self *RepoIndexRunForTest) await(t *testing.T, what string, done func(stepCount int, repo *repoIndexRepo) bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	for {
		stepCount, stepped := self.clock.steps()
		if func() bool {
			self.host.stateLock.Lock()
			defer self.host.stateLock.Unlock()
			repo := self.host.repos[self.repoId]
			return repo != nil && done(stepCount, repo)
		}() {
			return
		}
		select {
		case <-stepped:
		case <-ctx.Done():
			t.Fatalf("the host did not %s: %v", what, ctx.Err())
		}
	}
}

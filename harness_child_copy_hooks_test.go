//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The close of a writer's copy against a message and against the Harness's own
// close (DUE-23, §35.15).
package sidecar

import (
	"errors"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A writer whose first turn has ended with its branch pushed, and its parent.
func newTestHarnessPushedWriter(t *testing.T) (world *harnessTestWorld, parent, child *harnessAgent, branch harnessChildBranch) {
	t.Helper()
	settings := DefaultHarnessSettings()
	settings.PushChildAnswers = false
	world = newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: settings, TurnHooks: map[string]HarnessTurnHook{"pushed": testHarnessPushedWriters{}}})
	parent = world.agent(t, &HarnessAgentSpec{Name: "lead"}).(*harnessAgent)
	launched, err := world.harness.Launch(t.Context(), parent.Id(), &HarnessLaunchSpec{Name: "writer", Model: harnessTestModel})
	if err != nil {
		t.Fatal(err)
	}
	child = launched.(*harnessAgent)
	branch = harnessChildBranch{directory: "repo", name: harnessChildBranchName(parent.run.Id(), child.run.Id()), remote: "ur://network/repo"}
	child.branches = []harnessChildBranch{branch}
	parent.childTips = map[harnessChildBranch]string{branch: "tip"}
	// the end of a child's work reaches its parent after the child's own copy was looked at
	ended := make(chan struct{})
	parent.followWork(sync.OnceFunc(func() { close(ended) }))
	world.router.script(harnessTextCall("The page is written."))
	harnessPromptIdle(t, child, "Write the page")
	select {
	case <-ended:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the writer's turn never ended")
	}
	return world, parent, child, branch
}

// Closed once the child has left the Harness.
func testHarnessCopyGone(world *harnessTestWorld, child *harnessAgent) <-chan struct{} {
	gone := make(chan struct{})
	left := sync.OnceFunc(func() { close(gone) })
	child.followWork(func() {
		if _, open := world.harness.agentOf(child.Id()); !open {
			left()
		}
	})
	return gone
}

// DUE-23. A message can reach a merged writer after the look that found
// nothing left of its work and before the close. Its turn was cut and the
// message lost. The turn runs now, and the copy goes after it.
func TestHarnessWriterCopyKeepsNewTurn(t *testing.T) {
	world, parent, child, branch := newTestHarnessPushedWriter(t)
	footer := harnessTextCall("The footer is added.")
	footer.release = make(chan struct{})
	world.router.script(footer)
	message := sync.OnceValue(func() error { return child.Prompt(t.Context(), "Add a footer", nil) })
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "harness.child.copy_done" && key == child.Id().String() {
			message()
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	parent.stateLock.Lock()
	parent.childTips = nil
	parent.stateLock.Unlock()
	parent.closeMergedChildren([]harnessChildBranch{branch})
	if err := message(); err != nil || child.isClosed() || !child.Running() {
		t.Fatalf("the message was refused with %v, or its turn cut: closed %t, running %t", err, child.isClosed(), child.Running())
	}
	gone := testHarnessCopyGone(world, child)
	close(footer.release)
	select {
	case <-gone:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the copy stayed after the new turn")
	}
	if _, err := os.Stat(child.workspace.hostPath); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the copy still holds its storage: %v", err)
	}
	if calls := world.router.made(); len(calls) != 2 {
		t.Fatalf("the writer made %d calls", len(calls))
	}
}

// DUE-23. A copy that goes by itself as its writer's turn ends is waited for by
// the Harness's close, which would leave part of it on the disk otherwise.
func TestHarnessCloseWaitsForWriterCopy(t *testing.T) {
	world, parent, child, _ := newTestHarnessPushedWriter(t)
	leaving, held := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(held) })
	t.Cleanup(release)
	// only the close that the turn's end begins is held, not the one of the parent's end
	var arrived atomic.Bool
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "harness.child.copy_done" && key == child.Id().String() && arrived.CompareAndSwap(false, true) {
			close(leaving)
			<-held
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	parent.stateLock.Lock()
	parent.childTips = nil
	parent.stateLock.Unlock()
	world.router.script(harnessTextCall("Nothing to add."))
	harnessPromptIdle(t, child, "Anything to add?")
	select {
	case <-leaving:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the merged copy stayed after its writer's turn")
	}
	gone := testHarnessCopyGone(world, child)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		world.harness.Close()
	}()
	// the Harness closes the writer itself, and still waits for the close that has begun
	select {
	case <-gone:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the Harness's close left the writer open")
	}
	awaitTestParked(t, "the Harness's close, with a copy on its way out", "sync.WaitGroup.Wait", "sync.(*WaitGroup).Wait < sidecar.(*Harness).Close", closed)
	release()
	select {
	case <-closed:
	case <-time.After(testScaled(60 * time.Second)):
		t.Fatal("the Harness's close never ended")
	}
}

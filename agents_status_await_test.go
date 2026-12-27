//go:build !ios_extension && !sidecar_http

// A wait for a run's status to be written (AgentStatusWriter.AwaitRun), which a child on another device needs.

package sidecar

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// A context that tells when somebody waits on it.
type testAwaitedContext struct {
	context.Context
	once    sync.Once
	awaited chan struct{}
}

// Tells the first wait.
func (self *testAwaitedContext) Done() <-chan struct{} {
	self.once.Do(func() { close(self.awaited) })
	return self.Context.Done()
}

// Waits for runId's status beside the test: awaited closes once the wait has begun, and the answer follows.
func (self *testAgentStatusEnv) awaitRun(ctx context.Context, name AgentName, runId Id) (awaited chan struct{}, answered chan error) {
	watched := &testAwaitedContext{Context: ctx, awaited: make(chan struct{})}
	answered = make(chan error, 1)
	go func() { answered <- self.writer.AwaitRun(watched, name, runId) }()
	return watched.awaited, answered
}

// A run's first status is awaited while its write is in flight, and that of a run right after it until the minute
// between two writes is over.
func TestAgentStatusAwaitRunWaitsForItsWrite(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	held, release := make(chan struct{}), make(chan struct{})
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.beforeWrite = func() {
			close(held)
			<-release
		}
	}()
	status := env.working("one")
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: status})
	<-held
	awaited, answered := env.awaitRun(world.ctx, "fix", status.RunId)
	<-awaited
	select {
	case err := <-answered:
		t.Fatalf("a wait ended while the write was held: %v", err)
	default:
	}
	close(release)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if read, err := env.phone.Status(world.ctx, "fix"); err != nil || read.Status.RunId != status.RunId {
		t.Fatalf("another device reads %+v (%v) after the wait", read, err)
	}

	next := env.working("two")
	next.RunId = testConfigId("the run after")
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: next})
	awaited, answered = env.awaitRun(world.ctx, "fix", next.RunId)
	<-awaited
	if err := world.timers.AwaitTimers(world.ctx, 1); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-answered:
		t.Fatalf("a wait ended within a minute of the write before: %v", err)
	default:
	}
	world.timers.Advance(world.settings.StatusMinInterval)
	if err := <-answered; err != nil {
		t.Fatal(err)
	}
	if read, err := env.phone.Status(world.ctx, "fix"); err != nil || read.Status.RunId != next.RunId {
		t.Fatalf("another device reads %+v (%v) after the second wait", read, err)
	}
}

// Nothing is awaited where no write of the run is to come, a failed write is the answer, and a wait ends with its
// caller or with the writer.
func TestAgentStatusAwaitRunEndsWithoutAWrite(t *testing.T) {
	env := newTestAgentStatusEnv(t)
	world := env.world
	for _, name := range []AgentName{"fix", "unknown"} {
		if err := env.writer.AwaitRun(world.ctx, name, testConfigId("run")); err != nil {
			t.Fatalf("a run of %s nobody noted: %v", name, err)
		}
	}
	refused := errors.New("the store is away")
	func() {
		world.stateLock.Lock()
		defer world.stateLock.Unlock()
		world.nextWriteErrs = []error{refused}
	}()
	status := env.working("one")
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: status})
	if err := env.writer.AwaitRun(world.ctx, "fix", status.RunId); !errors.Is(err, refused) {
		t.Fatalf("a write that failed answers %v", err)
	}

	// the next run's status waits out the minute, which nobody moves here
	next := env.working("two")
	next.RunId = testConfigId("the run after")
	env.writer.Note(&AgentStatusNote{Name: "fix", Status: next})
	if err := env.writer.AwaitRun(world.ctx, "fix", status.RunId); err != nil {
		t.Fatalf("a run whose note a newer run's replaced: %v", err)
	}
	ctx, cancel := context.WithCancel(world.ctx)
	awaited, answered := env.awaitRun(ctx, "fix", next.RunId)
	<-awaited
	cancel()
	if err := <-answered; !errors.Is(err, context.Canceled) {
		t.Fatalf("a wait its caller ended answers %v", err)
	}
	awaited, answered = env.awaitRun(world.ctx, "fix", next.RunId)
	<-awaited
	env.writer.Close()
	if err := <-answered; !errors.Is(err, ErrSidecarClosed) {
		t.Fatalf("a wait whose writer closed answers %v", err)
	}
}

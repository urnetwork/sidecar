//go:build (darwin || linux) && !ios && !android && !ios_extension && !sidecar_http && !sdk_mobile_bind

package sidecar

// The lift of a lowered thread for whoever waits for its call (harness_priority.go).

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// DUE-22. A helper starts at the lowest priority, where a busy device can
// keep a single read waiting for most of a minute, and the turn that comes to
// wait for it lifts it. This helper goes on only once its thread has left the
// lowest class, so the turn ends on an idle device only if it does on a busy
// one. It stands before its first file, so no real disk decides the test.
func TestHarnessHostsTurnLiftsTheHelperItWaitsFor(t *testing.T) {
	loadTestHelper(t)
	lowest := testLowestPriority(t)
	if lowest() {
		t.Fatal("the test itself runs at the lowest priority")
	}
	world, agent, pool, sample := newTestHelpWorld(t)
	testHelpFiles(t, agent, "0123456789", "a.txt")
	var held, stayed atomic.Bool
	source := pool.sources[sample.SidecarId]
	source.Allowed = func(ctx context.Context) bool {
		if lowest() {
			held.Store(true)
			guard := time.After(testScaled(30 * time.Second))
			for lowest() {
				select {
				case <-guard:
					stayed.Store(true)
					return false
				default:
				}
				runtime.Gosched()
			}
		}
		return ctx.Err() == nil
	}
	pool.sources[sample.SidecarId] = source
	pool.hosts[sample.SidecarId].source = source
	release := make(chan struct{})
	world.router.script(&harnessScriptedCall{events: harnessTextCall("The note is short.").events, release: release})
	if err := agent.Prompt(t.Context(), "Read the note.", nil); err != nil {
		t.Fatal(err)
	}
	awaitTestState(t, "no helper started at the lowest priority", held.Load)
	close(release)
	if err := agent.WaitForIdle(t.Context()); err != nil {
		t.Fatal(err)
	}
	if stayed.Load() {
		t.Fatal("the turn waited for a helper that stayed at the lowest priority")
	}
	if agent.readAhead.over() {
		t.Fatal("the helper read on once the turn waited for it")
	}
	pool.stateLock.Lock()
	defer pool.stateLock.Unlock()
	if len(pool.hosts[sample.SidecarId].active) != 0 {
		t.Fatal("the helper left its room taken")
	}
}

// DUE-22. A call that is waited for before it begins isn't lowered, one that
// is waited for as it runs is lifted then, and one that nobody waits for
// stays lowered. No lift names a thread whose call is over.
func TestHarnessPriorityLift(t *testing.T) {
	lowest := testLowestPriority(t)
	if lowest() {
		t.Fatal("the test itself runs at the lowest priority")
	}
	for _, check := range []struct{ before, during bool }{{}, {before: true}, {during: true}} {
		thread := &harnessPriorityLift{}
		if check.before {
			thread.lift()
		}
		var started, ended bool
		thread.run(harnessBackground, func() {
			started = lowest()
			if check.during {
				lifted := make(chan struct{})
				go func() {
					defer close(lifted)
					thread.lift()
				}()
				<-lifted
			}
			ended = lowest()
		})
		if started == check.before || ended == (check.before || check.during) {
			t.Fatalf("%+v: at the lowest priority at the start %t, at the end %t", check, started, ended)
		}
		thread.lift()
		if thread.thread != 0 || thread.settle != nil {
			t.Fatalf("%+v: a call that is over still names its thread", check)
		}
	}
	if lowest() {
		t.Fatal("a lowered call left its caller at the lowest priority")
	}
}

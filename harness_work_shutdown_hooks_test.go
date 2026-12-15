//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"reflect"
	"sync"
	"testing"
	"time"
)

// Forces Harness shutdown to reach the agent publication wait before the
// clock reaches the coalescer's final delivery deadline.
func TestHarnessWorkShutdownWaitsAtAlreadyClosingAgent(t *testing.T) {
	waiting := make(chan struct{})
	arrived := sync.OnceFunc(func() { close(waiting) })
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "harness.shutdown.waiting_agent" {
			arrived()
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	testHarnessWorkGlobalShutdown(t, waiting)
}

// Publishes a report after a view registers and before its initial read.
func TestHarnessWorkSubscriptionHandoffOrdersConcurrentReport(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent, [3]string{"first", AgentToolWorkPlan, `{"goal":"First","steps":[]}`})
	registered, read := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(read) })
	t.Cleanup(release)
	SetTestHooks(&TestHooks{Barrier: func(name string, key string) {
		if name == "harness.work_subscribe.registered" && key == agent.Run().Id().String() {
			close(registered)
			<-read
		}
	}})
	t.Cleanup(func() { SetTestHooks(nil) })
	type subscription struct {
		update *HarnessWorkUpdate
		stop   func()
		err    error
	}
	subscribed := make(chan subscription, 1)
	updates := make(chan *HarnessWorkUpdate, 4)
	go func() {
		state, stop, err := world.harness.SubscribeWork(agent.Id(), agent.Run().Id(), func(event *HarnessEvent) {
			updates <- event.WorkUpdate()
		})
		subscribed <- subscription{update: state, stop: stop, err: err}
	}()
	<-registered
	harnessWorkPrompt(t, world, agent, [3]string{"next", AgentToolWorkPlan, `{"goal":"Second","steps":[]}`})
	continued := <-updates
	if continued == nil || continued.Revision != 1 || continued.ProgressRevision == 0 || continued.Work == nil ||
		continued.Work.Goal != "First" || continued.Work.Progress == nil || continued.Work.Progress.Ended != nil {
		t.Fatalf("the registered view missed the continued plan: %+v", continued)
	}
	release()
	view := <-subscribed
	if view.err != nil || view.update == nil || view.update.Revision != 2 || view.update.Work == nil ||
		view.update.Work.Goal != "Second" || view.update.Work.Progress == nil || view.update.Work.Progress.Ended == nil {
		t.Fatalf("the initial read missed the concurrent report: %+v, %v", view.update, view.err)
	}
	t.Cleanup(view.stop)
	world.clock.Advance(world.harness.settings.WorkUpdateMinInterval)
	select {
	case delivered := <-updates:
		if !reflect.DeepEqual(delivered, view.update) {
			t.Fatalf("the delivered report differs from the initial snapshot: callback %+v, snapshot %+v", delivered, view.update)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("timed out waiting for the concurrent report")
	}
}

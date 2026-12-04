//go:build sidecar_testhooks && !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"sync"
	"testing"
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
	concurrent := <-updates
	release()
	view := <-subscribed
	if view.err != nil || view.update == nil || concurrent == nil || concurrent.Revision != 2 ||
		view.update.Revision != concurrent.Revision || view.update.Work.Goal != "Second" {
		t.Fatalf("subscription handoff: callback %+v, snapshot %+v, %v", concurrent, view.update, view.err)
	}
	t.Cleanup(view.stop)
}

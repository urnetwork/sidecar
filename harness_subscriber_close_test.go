//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// A listener that is behind as its agent or the whole Harness closes still
// hears every event queued for it, in order. Only the work updates came, so
// whoever waited for a parked call's call_resumed waited without end. The
// close itself never waits for the listener. Each event left in the queue is
// a coin toss between the queue and the close, so with more than twenty of
// them a close that drops any cannot pass by luck.
func TestHarnessCloseDeliversQueuedEvents(t *testing.T) {
	for _, whole := range []bool{false, true} {
		approval := newHarnessApprovalWorld(t, nil)
		request := approval.request(t)
		spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{name: "held", tier: HarnessToolTierOutward,
			outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) { return request, nil }}}, false, HarnessProfileLocal)
		var stateLock sync.Mutex
		emitted := []*HarnessEvent{}
		settled := make(chan struct{}, 8)
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{Gate: approval.gate, Approvals: approval.approvals,
			Observer: func(agentId Id, event *HarnessEvent) {
				stateLock.Lock()
				defer stateLock.Unlock()
				emitted = append(emitted, event.Clone())
				if event.Type == HarnessEventAgentSettled {
					settled <- struct{}{}
				}
			}})
		approval.gate.runs = world.runs
		agent := world.agent(t, nil)
		emittedNow := func() []*HarnessEvent {
			stateLock.Lock()
			defer stateLock.Unlock()
			return slices.Clone(emitted)
		}
		before := len(emittedNow())

		held, release, heard := make(chan struct{}), make(chan struct{}), make(chan *HarnessEvent, 1024)
		hold, free := sync.OnceFunc(func() { close(held) }), sync.OnceFunc(func() { close(release) })
		listener := func(event *HarnessEvent) {
			hold()
			<-release
			heard <- event
		}
		subscribe, closeView := agent.Subscribe, agent.Close
		if whole {
			subscribe, closeView = world.harness.Subscribe, world.harness.Close
		}
		t.Cleanup(subscribe(listener))
		t.Cleanup(free)

		// the turn parks its call, and the approval resumes it into another turn
		world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("waiting"), harnessTextCall("complete"))
		harnessPromptIdle(t, agent, "make the alias")
		<-settled
		approval.approvals.decide(approval.gate.approvalId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, ApprovalStatusApproved)
		<-settled
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		queued := emittedNow()[before:]
		if len(queued) <= 20 || !slices.ContainsFunc(queued, func(event *HarnessEvent) bool { return event.Type == HarnessEventCallResumed }) {
			t.Fatalf("the run did not leave its resumed call and enough events queued: %v", harnessEventTypesOf(queued))
		}

		<-held
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			closeView()
		}()
		select {
		case <-closed:
		case <-time.After(testScaled(30 * time.Second)):
			t.Fatalf("the close waits for its listener, the whole Harness %t", whole)
		}
		free()
	queue:
		for i, event := range queued {
			select {
			case got := <-heard:
				if got.Seq != event.Seq || got.Type != event.Type {
					t.Errorf("event %d of %d is %s, seq %d, and not %s, seq %d, the whole Harness %t", i+1, len(queued), got.Type, got.Seq, event.Type, event.Seq, whole)
					break queue
				}
			case <-time.After(testScaled(5 * time.Second)):
				t.Errorf("the close dropped %d of %d queued events, the whole Harness %t: %v", len(queued)-i, len(queued), whole, harnessEventTypesOf(queued[i:]))
				break queue
			}
		}
	}
}

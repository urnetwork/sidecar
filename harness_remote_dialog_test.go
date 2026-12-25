//go:build !ios_extension && !sidecar_http && !js

// What becomes of a remote agent's dialog when the link it was shown over ends, or its person attaches after it was
// raised (DESIGN-COMPUTE §7.10): the agent waits without a deadline, so the person must still be able to answer.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// An agent on another device whose model call failed, and the person's view of that device.
type testHarnessRemoteDialog struct {
	t       *testing.T
	core    *Sidecar
	name    string
	count   *atomic.Int32
	control *HarnessRemoteControl
	opened  string
	agent   *harnessAgent
	log     *harnessEventLog
}

// The agent is asked for work once the view watches it, so its failure is a dialog for the person.
func newTestHarnessRemoteDialog(t *testing.T) *testHarnessRemoteDialog {
	t.Helper()
	core, devices, name, count, _ := testHarnessRemoteControl(t)
	host := newHarnessTestWorld(t, nil, nil, &HarnessArgs{OpenRuns: testHarnessOpenRuns(t)})
	devices.server.target = host.harness
	host.router.script(&harnessScriptedCall{refuse: &InferError{Code: InferErrorModelRefused, Model: harnessTestModel, Message: "the model stopped"}},
		harnessTextCall("Going on."))
	world := &testHarnessRemoteDialog{t: t, core: core, name: name, count: count, control: core.NewHarnessRemoteControl(t.Context())}
	t.Cleanup(world.control.Close)
	world.opened = world.must(world.control, "manage", "", struct{}{}).View
	launched := world.must(world.control, "launch", world.opened, &HarnessRemoteLaunch{Name: "reader", Model: harnessTestModel, Instructions: "Read the notes."}).Agent
	id, err := ParseId(launched)
	if err != nil {
		t.Fatal(err)
	}
	agent, ok := host.harness.agentOf(id)
	if !ok {
		t.Fatal("the launched agent is not on its host")
	}
	world.agent, world.log = agent, harnessCollect(t, agent)
	world.must(world.control, "watch", world.opened, &HarnessWatchOptions{Level: "all"})
	if err := agent.Prompt(t.Context(), "Read them.", nil); err != nil {
		t.Fatal(err)
	}
	return world
}

func (self *testHarnessRemoteDialog) call(control *HarnessRemoteControl, operation string, view string, body any) (*HarnessRemoteReply, error) {
	self.t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		self.t.Fatal(err)
	}
	return control.Call(self.t.Context(), &HarnessRemoteParams{Operation: operation, Harness: self.name, View: view, Body: data})
}

func (self *testHarnessRemoteDialog) must(control *HarnessRemoteControl, operation string, view string, body any) *HarnessRemoteReply {
	self.t.Helper()
	reply, err := self.call(control, operation, view, body)
	if err != nil {
		self.t.Fatalf("%s: %v", operation, err)
	}
	return reply
}

// The dialog the view is shown next.
func (self *testHarnessRemoteDialog) asked(control *HarnessRemoteControl, view string) *HarnessUiRequest {
	self.t.Helper()
	guard := time.After(60 * time.Second)
	for {
		for _, raw := range self.must(control, "events", view, struct{}{}).Events {
			event := &HarnessEvent{}
			if err := json.Unmarshal(raw, event); err != nil {
				self.t.Fatal(err)
			}
			if request := event.UiRequest(); request != nil {
				if event.Agent != self.agent.Id().String() || !slices.Contains(request.Options, HarnessFailureRetry) {
					self.t.Fatalf("%s is asked %+v", event.Agent, request)
				}
				return request
			}
		}
		select {
		case <-guard:
			self.t.Fatal("the view was shown no dialog")
		default:
			runtime.Gosched()
		}
	}
}

func (self *testHarnessRemoteDialog) retry(control *HarnessRemoteControl, view string, id string) error {
	self.t.Helper()
	_, err := self.call(control, "respond_ui", view, map[string]string{"id": id, "value": HarnessFailureRetry})
	return err
}

// The agent calls its model again and ends its run as one that never failed does.
func (self *testHarnessRemoteDialog) goesOn() {
	self.t.Helper()
	events := self.log.until(self.t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		self.t.Fatalf("the agent stopped with %q", reason)
	}
}

// A dialog outlives the link it was shown over. While its host can't be reached the answer is said to be unsent and the
// dialog stays, and the first answer that reaches the host is the only one.
func TestHarnessRemoteDialogOutlivesItsLink(t *testing.T) {
	world := newTestHarnessRemoteDialog(t)
	request := world.asked(world.control, world.opened)
	id, _ := harnessWatchId(world.opened)
	view := world.control.views[id]
	host := view.link.host
	host.lock.Lock()
	open, link := host.open, host.link
	host.open = func(context.Context, string) (*HarnessRemoteSession, error) { return nil, errors.New("no route to it") }
	host.lock.Unlock()
	link.Close()
	if reading := world.must(world.control, "events", world.opened, struct{}{}); !reading.Reconnecting {
		t.Fatalf("a view whose host is away reads %+v", reading)
	}
	if err := world.retry(world.control, world.opened, request.Id); !errors.Is(err, ErrHarnessRemoteReconnecting) {
		t.Fatalf("an answer while the host is away: %v", err)
	}
	// so with one that finds only as it is sent that the link is gone
	choice := HarnessFailureRetry
	var unsent *harnessRemoteUnsent
	if err := view.answer(t.Context(), &HarnessUiResponse{Id: request.Id, Value: &choice}); !errors.As(err, &unsent) {
		t.Fatalf("an answer that could not be sent: %v", err)
	}

	host.lock.Lock()
	host.open = open
	host.lock.Unlock()
	dials := world.count.Load()
	if err := world.retry(world.control, world.opened, request.Id); err != nil || world.count.Load() != dials+1 {
		t.Fatalf("an answer once the host is back: %v after %d dials more", err, world.count.Load()-dials)
	}
	world.goesOn()
	if err := world.retry(world.control, world.opened, request.Id); !errors.Is(err, ErrHarnessRpcRefused) {
		t.Fatalf("a second answer: %v", err)
	}
}

// A person who attaches after the dialog was raised is asked too. One that was answered is not asked again.
func TestHarnessRemoteDialogReachesALaterView(t *testing.T) {
	world := newTestHarnessRemoteDialog(t)
	first := world.asked(world.control, world.opened)
	world.control.Close()

	control := world.core.NewHarnessRemoteControl(t.Context())
	defer control.Close()
	opened := world.must(control, "manage", "", struct{}{}).View
	world.must(control, "watch", opened, &HarnessWatchOptions{Agents: []string{world.agent.Id().String()}})
	request := world.asked(control, opened)
	if request.Id == first.Id {
		t.Fatal("a view was given another's reference to the dialog")
	}
	if err := world.retry(control, opened, request.Id); err != nil {
		t.Fatal(err)
	}
	world.goesOn()
	if since, waits := world.agent.harness.ui.relayedSince(world.agent.Id()); waits {
		t.Fatalf("an answered dialog still waits, since %d", since)
	}
}

// Only a request that may cross to another device moves where a watch begins, and the oldest of them does.
func TestHarnessUiRelayedSince(t *testing.T) {
	agent, other := NewId(), NewId()
	choices := []string{HarnessFailureRetry}
	broker := NewHarnessUiBroker(&HarnessUiBrokerArgs{})
	broker.idPendings = map[string]*harnessUiPending{
		"key":     {agentId: agent, beforeSeq: 2, request: &HarnessUiRequest{Id: "key", Method: HarnessUiInput, Title: "The key"}},
		"stop":    {agentId: agent, beforeSeq: 3, request: &HarnessUiRequest{Id: "stop", Method: HarnessUiConfirm, Title: "Stop it?"}},
		"failure": {agentId: agent, beforeSeq: 7, request: &HarnessUiRequest{Id: "failure", Method: HarnessUiSelect, Options: choices}},
		"policy":  {agentId: agent, beforeSeq: 5, request: &HarnessUiRequest{Id: "policy", Method: HarnessUiDisclosure, DisclosureId: "policy", DisclosureVersion: 2}},
		"others":  {agentId: other, beforeSeq: 1, request: &HarnessUiRequest{Id: "others", Method: HarnessUiSelect, Options: choices}},
	}
	if since, waits := broker.relayedSince(agent); !waits || since != 5 {
		t.Errorf("a watch begins after %d, %t, want 5", since, waits)
	}
	if since, waits := broker.relayedSince(NewId()); waits {
		t.Errorf("a watch of an agent that asks nothing begins after %d", since)
	}
}

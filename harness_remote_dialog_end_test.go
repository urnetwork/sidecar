//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"slices"
	"testing"
	"time"
)

// A device that watches the agent of another, as an app there does.
type testDialogViewer struct {
	ctx  context.Context
	call func(operation string, args any) (*HarnessRemoteReply, error)
	view *harnessRemoteControlView
}

// The host's broker, its run watched by a person there, and what opens a view of its agent on the other device.
func newTestDialogViewers(t *testing.T) (devices *testSshDevices, name string, open func() *testDialogViewer) {
	t.Helper()
	core, devices, name, _, _ := testHarnessRemoteControl(t)
	h := devices.server.target
	h.view.Store(newHarnessViewLog(h.settings))
	h.ui = NewHarnessUiBroker(&HarnessUiBrokerArgs{Emit: h.Emit})
	t.Cleanup(h.ui.AttachPerson(devices.agent.run.Id()))
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(60*time.Second))
	t.Cleanup(cancel)
	return devices, name, func() *testDialogViewer {
		t.Helper()
		control := core.NewHarnessRemoteControl(ctx)
		t.Cleanup(control.Close)
		opened, err := control.Call(ctx, testJoinParams(t, name, "", "manage", nil))
		if err != nil {
			t.Fatal(err)
		}
		viewId, _ := ParseId(opened.View)
		viewer := &testDialogViewer{ctx: ctx, view: control.views[viewId], call: func(operation string, args any) (*HarnessRemoteReply, error) {
			return control.Call(ctx, testJoinParams(t, name, opened.View, operation, args))
		}}
		if _, err := viewer.call("watch", &HarnessWatchOptions{Agents: []string{devices.agent.id.String()}}); err != nil {
			t.Fatal(err)
		}
		return viewer
	}
}

func (self *testDialogViewer) next(t *testing.T, eventType HarnessEventType) *HarnessEvent {
	t.Helper()
	for {
		reply, err := self.call("events", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range reply.Events {
			event := &HarnessEvent{}
			if err := json.Unmarshal(raw, event); err != nil {
				t.Fatal(err)
			}
			if event.Type == eventType {
				return event
			}
		}
		select {
		case <-self.ctx.Done():
			t.Fatalf("no %s", eventType)
		default:
			runtime.Gosched()
		}
	}
}

func (self *testDialogViewer) answer(key string, value string) error {
	_, err := self.call("respond_ui", map[string]string{"id": key, "value": value})
	return err
}

// A dialog that the person answers in one place closes in the others that show it: on the device where the agent runs, and
// in each view of another. A view is told that it ended, by the name that the view has for it, and nothing of the answer.
// The one that answered is told so too, since the answer alone closes nothing there.
func TestHarnessRemoteDialogEndsInEveryView(t *testing.T) {
	devices, name, open := newTestDialogViewers(t)
	h, agentId, runId := devices.server.target, devices.agent.id, devices.agent.run.Id()
	viewers := []*testDialogViewer{open(), open()}
	retry := HarnessFailureRetry
	for i, answeredBy := range []string{"the host", "the first view", "the second view"} {
		asked := &HarnessUiRequest{Id: "ask " + answeredBy, Method: HarnessUiSelect, Options: []string{retry}}
		answers := harnessAskAsync(h.ui, runId, agentId, asked)
		keys := []string{}
		for _, viewer := range viewers {
			request := viewer.next(t, HarnessEventUiRequest).UiRequest()
			if request == nil || request.Id == asked.Id || slices.Contains(keys, request.Id) {
				t.Fatalf("%s: a view shows %+v", answeredBy, request)
			}
			keys = append(keys, request.Id)
		}
		if i == 0 {
			if err := h.ui.Respond(&HarnessUiResponse{Id: asked.Id, Value: &retry}); err != nil {
				t.Fatal(err)
			}
		} else if err := viewers[i-1].answer(keys[i-1], retry); err != nil {
			t.Fatalf("%s: %v", answeredBy, err)
		}
		if answer := harnessAwaitAnswer(t, answers); answer.err != nil || answer.response.Value == nil || *answer.response.Value != retry {
			t.Fatalf("%s: %+v", answeredBy, answer)
		}
		for j, viewer := range viewers {
			ended := viewer.next(t, HarnessEventUiResponse)
			id := ""
			if !ended.Decode("id", &id) || id != keys[j] || ended.Agent != agentId.String() || ended.Enclave != name || !slices.Equal(ended.FieldNames(), []string{"id"}) {
				t.Errorf("%s: view %d is told %+v, want the end of %s", answeredBy, j, ended, keys[j])
			}
			if err := viewer.answer(keys[j], retry); !errors.Is(err, ErrHarnessRpcRefused) {
				t.Errorf("%s: view %d answers what ended: %v", answeredBy, j, err)
			}
		}
	}
	for i, viewer := range viewers {
		viewer.view.lock.Lock()
		if len(viewer.view.dialogs) != 0 || len(viewer.view.answeredDialogs) != 0 {
			t.Errorf("view %d holds %d dialogs and %d that it answered", i, len(viewer.view.dialogs), len(viewer.view.answeredDialogs))
		}
		viewer.view.lock.Unlock()
	}
}

// A view shows nothing for the end of a dialog that it never had, of another agent's, or of one that it was told before.
func TestHarnessRemoteDialogEndIsOfAShownDialog(t *testing.T) {
	agentId, otherId := NewId(), NewId()
	view := &harnessRemoteControlView{
		control: &HarnessRemoteControl{settings: DefaultHarnessSettings()}, name: "enclave:studio",
		dialogs: map[string]*harnessRemoteDialog{},
	}
	deliver := func(agentId Id, seq uint64, event *HarnessEvent) (told int) {
		t.Helper()
		event.Agent, event.Seq, event.Enclave = agentId.String(), seq, view.name
		view.deliver(&HarnessRemoteSession{}, event)
		events, _, err := view.read()
		if err != nil {
			t.Fatal(err)
		}
		return len(events)
	}
	end := func() *HarnessEvent { return NewHarnessUiResponseEvent(&HarnessUiResponse{Id: "one"}) }
	if deliver(agentId, 1, end()) != 0 {
		t.Error("told the end of a dialog that was never shown")
	}
	if deliver(agentId, 2, NewHarnessUiRequestEvent(&HarnessUiRequest{Id: "one", Method: HarnessUiDisclosure, DisclosureId: "policy", DisclosureVersion: 2})) != 1 {
		t.Fatal("no dialog")
	}
	if deliver(otherId, 1, end()) != 0 || len(view.dialogs) != 1 {
		t.Error("another agent ended the dialog")
	}
	if deliver(agentId, 3, end()) != 1 || len(view.dialogs) != 0 {
		t.Error("the dialog did not end")
	}
	if deliver(agentId, 4, end()) != 0 {
		t.Error("told the end twice")
	}
}

// A device of an earlier version ends its watch at an event that it doesn't expect, so it is told the end of no dialog. It
// says nothing of them in its handshake, and one that takes them does.
func TestHarnessRemoteDialogEndGoesToWhoTakesIt(t *testing.T) {
	for _, takes := range []bool{false, true} {
		callerLink, receiverLink := NewHarnessAttachPipe(testHarnessPersonHeader(), nil)
		caller, receiver := NewHarnessRpcCodec(callerLink, HarnessRpcCaller, nil), NewHarnessRpcCodec(receiverLink, HarnessRpcReceiver, nil)
		accepted := make(chan error, 1)
		go func() {
			_, err := receiver.AcceptHello(NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr))
			accepted <- err
		}()
		hello := NewHarnessRpcHelloArgs(HarnessRpcModeManage, HarnessRpcHarnessUr)
		hello.DialogEnds = takes
		if _, err := caller.Hello(hello); err != nil {
			t.Fatal(err)
		}
		if err := <-accepted; err != nil {
			t.Fatal(err)
		}
		if receiver.takesDialogEnds() != takes {
			t.Errorf("a caller that takes them %t: %t", takes, receiver.takesDialogEnds())
		}

		world := newHarnessTestWorld(t, newHarnessScriptedRouter(t), nil, nil)
		agent := world.agent(t, &HarnessAgentSpec{Name: "writer"})
		watch := newTestPlanWatch(t, world, agent)
		watch.send.codec.peerTakesDialogEnds = takes
		if err := watch.begin(t.Context()); err != nil {
			t.Fatal(err)
		}
		value := HarnessFailureRetry
		mustEmit(t, world.harness, agent.Id(), NewHarnessUiRequestEvent(&HarnessUiRequest{Id: "failed", Method: HarnessUiSelect, Options: []string{value}}))
		mustEmit(t, world.harness, agent.Id(), NewHarnessUiResponseEvent(&HarnessUiResponse{Id: "failed", Value: &value}))
		mustEmit(t, world.harness, agent.Id(), NewHarnessAgentStartEvent())
		told := []HarnessEventType{}
		for !slices.Contains(told, HarnessEventAgentStart) {
			event := watch.next(t)
			if event.Type == HarnessEventUiResponse && !slices.Equal(event.FieldNames(), []string{"id"}) {
				t.Errorf("told %v of the answer", event.FieldNames())
			}
			if slices.Contains([]HarnessEventType{HarnessEventUiRequest, HarnessEventUiResponse, HarnessEventAgentStart}, event.Type) {
				told = append(told, event.Type)
			}
		}
		want := []HarnessEventType{HarnessEventUiRequest, HarnessEventAgentStart}
		if takes {
			want = slices.Insert(want, 1, HarnessEventUiResponse)
		}
		if !slices.Equal(told, want) {
			t.Errorf("a device that takes them %t is told %v", takes, told)
		}
		if watch.log.Waits() == takes {
			t.Errorf("a device that takes them %t has a dialog that waits %t", takes, watch.log.Waits())
		}
		watch.send.close()
	}
}

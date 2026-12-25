//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// A device whose private questions wait for the person's terminal, and the daemon's two methods over it.
type testHumanQueue struct {
	t       *testing.T
	device  *humanInputDevice
	world   *testApproverWorld
	request *HumanInputRequest
	queue   *HumanInputQueue
	agent   bool
}

type testHumanQueueHost struct {
	SidecarHost
	*HumanInputQueue
}

func newTestHumanQueue(t *testing.T) *testHumanQueue {
	device, world, request := newTestHumanDevice(t)
	queue := NewHumanInputQueue(func(*Sidecar) SidecarPresenceCheck { return device.check })
	device.dialog = queue.ask
	world.sidecar.host = &testHumanQueueHost{SidecarHost: world.sidecar.host, HumanInputQueue: queue}
	return &testHumanQueue{t: t, device: device, world: world, request: request, queue: queue}
}

func (self *testHumanQueue) call(ctx context.Context, name string, confirmed bool, params any, result any) error {
	self.t.Helper()
	data, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	methods := HumanInputDaemonMethods(func(context.Context, *DaemonCall) bool { return self.agent })
	at := slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == name })
	reply, err := methods[at].Handler(ctx, &DaemonCall{Sidecar: self.world.sidecar, Confirmed: confirmed, Params: data,
		Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 1}})
	if err != nil {
		return err
	}
	if err := checkDaemonReply(reply); err != nil {
		self.t.Fatalf("%s's reply: %v", name, err)
	}
	if name == HumanInputMethodAnswer && !bytes.Equal(data, make([]byte, len(data))) {
		self.t.Error("the call's params keep what was typed")
	}
	if data, err = json.Marshal(reply); err == nil && result != nil {
		err = json.Unmarshal(data, result)
	}
	return err
}

// Asks for the device's request, and answers what came of it.
func (self *testHumanQueue) ask(ctx context.Context) (answered func() (*HumanInputAnswer, error)) {
	self.t.Helper()
	type outcome struct {
		answer *HumanInputAnswer
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		answer, err := self.device.Prompt(ctx, self.request)
		done <- outcome{answer: answer, err: err}
	}()
	return func() (*HumanInputAnswer, error) {
		self.t.Helper()
		select {
		case ended := <-done:
			return ended.answer, ended.err
		case <-time.After(10 * time.Second):
			self.t.Fatal("the question got no answer")
			return nil, nil
		}
	}
}

func (self *testHumanQueue) waiting(after uint64) *HumanInputWaiting {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), 10*time.Second)
	defer cancel()
	waiting := &HumanInputWaiting{}
	if err := self.call(ctx, HumanInputMethodWaiting, false, &HumanInputWaitingParams{After: after}, waiting); err != nil {
		self.t.Fatal(err)
	}
	return waiting
}

// A question waits, a terminal that follows it hears of it, and the answer goes on only with the device's proof over the
// request that was shown. An answer that doesn't fit leaves it waiting, and none is taken twice.
func TestHumanInputQueueAnswersOnce(t *testing.T) {
	queue := newTestHumanQueue(t)
	first := queue.waiting(0)
	if first.Version == 0 || len(first.Requests) != 0 {
		t.Fatalf("before a question: %+v", first)
	}
	answered := queue.ask(t.Context())
	waiting := queue.waiting(first.Version)
	if len(waiting.Requests) != 1 || waiting.Requests[0].RequestId != queue.request.RequestId || waiting.Requests[0].Call != queue.request.Call {
		t.Fatalf("%+v", waiting)
	}
	typed := []byte("synthetic-private-response")
	for what, params := range map[string]*HumanInputAnswerParams{
		"no value":     {Uses: []string{""}},
		"an empty one": {Values: [][]byte{{}}, Uses: []string{""}},
		"another use":  {Values: [][]byte{typed}, Uses: []string{"always"}},
		"two values":   {Values: [][]byte{typed, typed}, Uses: []string{"", ""}},
	} {
		params.RequestId = queue.request.RequestId
		if err := queue.call(t.Context(), HumanInputMethodAnswer, true, params, nil); !errors.Is(err, ErrHumanInputField) {
			t.Errorf("%s: %v", what, err)
		}
	}
	if still := queue.waiting(0); len(still.Requests) != 1 || still.Version != waiting.Version {
		t.Errorf("an answer that doesn't fit ended the question: %+v", still)
	}
	params := &HumanInputAnswerParams{RequestId: queue.request.RequestId, Values: [][]byte{typed}, Uses: []string{HumanInputUseRun}}
	if err := queue.call(t.Context(), HumanInputMethodAnswer, true, params, nil); err != nil {
		t.Fatal(err)
	}
	answer, err := answered()
	if err != nil || len(answer.Values) != 1 || !bytes.Equal(answer.Values[0], typed) || answer.Uses[0] != HumanInputUseRun {
		t.Fatalf("the question got %v", err)
	}
	defer answer.clear()
	transcript, err := queue.request.Approval(answer.Uses)
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.device.Verify(t.Context(), answer.DeviceId, transcript, answer.Proof); err != nil {
		t.Errorf("the proof: %v", err)
	}
	if err := queue.call(t.Context(), HumanInputMethodAnswer, true, params, nil); !errors.Is(err, ErrHumanInputNotWaiting) {
		t.Errorf("a second answer: %v", err)
	}
	if after := queue.waiting(waiting.Version); len(after.Requests) != 0 {
		t.Errorf("it still waits: %+v", after)
	}
}

// A refusal, the run's end and a device that can't check its person each end the call, and none sends anything.
func TestHumanInputQueueEndsWithoutAnAnswer(t *testing.T) {
	queue := newTestHumanQueue(t)
	version := queue.waiting(0).Version
	answered := queue.ask(t.Context())
	version = queue.waiting(version).Version
	params := &HumanInputAnswerParams{RequestId: queue.request.RequestId, Decline: true, Values: [][]byte{[]byte("typed before")}}
	if err := queue.call(t.Context(), HumanInputMethodAnswer, true, params, nil); err != nil {
		t.Fatal(err)
	}
	if answer, err := answered(); answer != nil || !errors.Is(err, ErrHumanInputDeclined) {
		t.Errorf("a refusal: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	version = queue.waiting(0).Version
	answered = queue.ask(ctx)
	version = queue.waiting(version).Version
	cancel()
	if answer, err := answered(); answer != nil || !errors.Is(err, ErrHumanInputDeclined) {
		t.Errorf("the run's end: %v", err)
	}
	if left := queue.waiting(version); len(left.Requests) != 0 {
		t.Errorf("a question outlives its run: %+v", left)
	}

	queue.world.authority.stateLock.Lock()
	queue.world.authority.liveKeys = nil
	queue.world.authority.stateLock.Unlock()
	if answer, err := queue.ask(t.Context())(); answer != nil || !errors.Is(err, ErrHumanInputNotHere) {
		t.Errorf("a device without a presence key: %v", err)
	}
	unable := NewHumanInputQueue(func(*Sidecar) SidecarPresenceCheck { return nil })
	if unable.HumanInputFor(queue.world.sidecar) != nil || (*HumanInputQueue)(nil).HumanInputFor(queue.world.sidecar) != nil {
		t.Error("a device that can't check its person takes a question")
	}
}

// No process under an agent reads a question or answers one, and nobody answers without a confirmation.
func TestHumanInputQueueIsThePersonsAlone(t *testing.T) {
	queue := newTestHumanQueue(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	version := queue.waiting(0).Version
	answered := queue.ask(ctx)
	queue.waiting(version)
	params := &HumanInputAnswerParams{RequestId: queue.request.RequestId, Values: [][]byte{[]byte("an agent's guess")}, Uses: []string{""}}
	if err := queue.call(ctx, HumanInputMethodAnswer, false, params, nil); !errors.Is(err, ErrHarnessPersonOnly) {
		t.Errorf("unconfirmed: %v", err)
	}
	queue.agent = true
	for name, sent := range map[string]any{HumanInputMethodWaiting: &HumanInputWaitingParams{}, HumanInputMethodAnswer: params} {
		if err := queue.call(ctx, name, name == HumanInputMethodAnswer, sent, nil); !errors.Is(err, ErrHarnessPersonOnly) {
			t.Errorf("%s below an agent: %v", name, err)
		}
	}
	queue.agent = false
	if still := queue.waiting(0); len(still.Requests) != 1 {
		t.Errorf("an agent's call ended the question: %+v", still)
	}
	cancel()
	answered()
}

//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's private dialogs over a synthetic enrolled member and an authenticator in memory: a request is listed for
// the person alone, the answer to exactly the one shown reaches its call once presence verified, and nothing else ends
// or fills it.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A host whose private dialogs are inputs.
type testDaemonHumanHost struct {
	SidecarHost
	inputs *DaemonHumanInputs
}

// The inputs behind the host's dialogs.
func (self *testDaemonHumanHost) DaemonHumanInputs() *DaemonHumanInputs {
	return self.inputs
}

// An authenticator that says when it is asked and answers once released, or gives up with its context.
type testHeldPresenceProvider struct {
	*testPresenceProvider
	asked   chan struct{}
	release chan struct{}
}

// Tells of the ask, and answers once released.
func (self *testHeldPresenceProvider) Assert(ctx context.Context, keyId []byte, message []byte) (*bridge.WebAuthnEvidence, error) {
	self.asked <- struct{}{}
	select {
	case <-self.release:
		return self.testPresenceProvider.Assert(ctx, keyId, message)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// What one Prompt returned.
type testDaemonHumanResult struct {
	answer *HumanInputAnswer
	err    error
}

// One device's queue, its authenticator holding the presence key the member registered there.
type testDaemonHumanWorld struct {
	t         *testing.T
	sidecar   *Sidecar
	inputs    *DaemonHumanInputs
	provider  *testPresenceProvider
	device    *daemonHumanDevice
	request   *HumanInputRequest
	methods   map[string]*DaemonMethod
	ancestor  bool
	authority *testActAuthority
}

// The world, its queue over held where it is set and over the plain authenticator otherwise.
func newTestDaemonHumanWorld(t *testing.T, held func(*testPresenceProvider) PresenceProvider) *testDaemonHumanWorld {
	t.Helper()
	_, approver, request := newTestHumanDevice(t)
	request.AgentName, request.DeviceName = "build-helper", "dana-laptop"
	world := &testDaemonHumanWorld{
		t: t, sidecar: approver.sidecar, authority: approver.authority, request: request,
		provider: newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256), methods: map[string]*DaemonMethod{},
	}
	handle, err := world.provider.Register(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	approver.authority.stateLock.Lock()
	approver.authority.liveKeys = []*bridge.KeyRow{world.provider.row(handle.KeyId, approver.memberId, request.DeviceId)}
	approver.authority.stateLock.Unlock()
	provider := PresenceProvider(world.provider)
	if held != nil {
		provider = held(world.provider)
	}
	world.inputs = NewDaemonHumanInputs(&DaemonHumanInputsArgs{Provider: func() PresenceProvider { return provider }, Clock: world.sidecar.clock})
	world.sidecar.host = &testDaemonHumanHost{SidecarHost: world.sidecar.host, inputs: world.inputs}
	world.device = newDaemonHumanDevice(world.inputs, world.sidecar)
	for _, method := range DaemonHumanInputMethods(func(context.Context, *DaemonCall) bool { return world.ancestor }) {
		world.methods[method.Name] = method
	}
	return world
}

// Asks the person, as a call does.
func (self *testDaemonHumanWorld) prompt(ctx context.Context) <-chan testDaemonHumanResult {
	results := make(chan testDaemonHumanResult, 1)
	go func() {
		answer, err := self.device.Prompt(ctx, self.request)
		results <- testDaemonHumanResult{answer: answer, err: err}
	}()
	return results
}

// Calls a method as the person's own terminal does, its session ending with sessionDone.
func (self *testDaemonHumanWorld) call(name string, params any, result any, sessionDone chan struct{}) error {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}, Confirmed: self.methods[name].Confirm,
		Sidecar: self.sidecar, Params: encoded, SessionDone: sessionDone}
	reply, err := self.methods[name].Handler(self.t.Context(), call)
	if name == HumanInputsMethodSubmit && slices.ContainsFunc(encoded, func(b byte) bool { return b != 0 }) {
		self.t.Error("the daemon kept a submit's own bytes")
	}
	if err != nil {
		return err
	}
	if err := checkDaemonReply(reply); err != nil {
		self.t.Fatal(err)
	}
	if encoded, err = json.Marshal(reply); err != nil {
		self.t.Fatal(err)
	}
	return json.Unmarshal(encoded, result)
}

// The list once it moved past after.
func (self *testDaemonHumanWorld) pending(after string) *DaemonHumanPending {
	self.t.Helper()
	view := &DaemonHumanPending{}
	params := &DaemonHumanPendingParams{After: after, WaitMs: time.Minute.Milliseconds()}
	if err := self.call(HumanInputsMethodPending, params, view, nil); err != nil {
		self.t.Fatal(err)
	}
	return view
}

// The one request once it waits for an answer, past any list where an answer is being verified.
func (self *testDaemonHumanWorld) waiting(after string) (*DaemonHumanRequest, string) {
	self.t.Helper()
	for {
		view := self.pending(after)
		if len(view.Requests) == 1 && !view.Requests[0].Answering {
			return view.Requests[0], view.Cursor
		}
		after = view.Cursor
	}
}

// Submits value for the request shown, once.
func (self *testDaemonHumanWorld) submit(shown *HumanInputRequest, value string, sessionDone chan struct{}) (string, error) {
	self.t.Helper()
	reply := &DaemonHumanSubmitted{}
	err := self.call(HumanInputsMethodSubmit, &DaemonHumanSubmitParams{Shown: *shown, Values: [][]byte{[]byte(value)}, Uses: []string{""}}, reply, sessionDone)
	return reply.Outcome, err
}

// The person reads the whole request, submits once and their presence is checked once. Their answer reaches the call
// that asked with a proof good for one use, and the list holds the request until then and no value ever.
func TestDaemonHumanInputAnswered(t *testing.T) {
	const value = "synthetic-daemon-answer"
	world := newTestDaemonHumanWorld(t, nil)
	if !world.device.HumanInputReady() {
		t.Fatal("a device whose authenticator holds its registered key cannot ask")
	}
	empty := world.pending("")
	if len(empty.Requests) != 0 || empty.Cursor == "" {
		t.Fatalf("an empty queue lists %+v", empty)
	}
	results := world.prompt(t.Context())
	waiting, _ := world.waiting(empty.Cursor)
	shown := waiting.Shown()
	if shown.AgentName != "build-helper" || shown.DeviceName != "dana-laptop" || shown.Destination != world.request.Destination ||
		shown.Call != world.request.Call || !slices.Equal(shown.Fields, world.request.Fields) || shown.RequestId != world.request.RequestId {
		t.Fatalf("the dialog is told %+v", shown)
	}
	if outcome, err := world.submit(shown, value, nil); err != nil || outcome != HumanInputSubmitted {
		t.Fatalf("the submit ended %q, %v", outcome, err)
	}
	result := <-results
	if result.err != nil || len(result.answer.Values) != 1 || string(result.answer.Values[0]) != value {
		t.Fatalf("the call was given %v, %v", result.answer, result.err)
	}
	if _, asserts := world.provider.counts(); asserts != 1 {
		t.Fatalf("one submit asked for the person's presence %d times", asserts)
	}
	transcript, err := world.request.Approval(result.answer.Uses)
	if err != nil {
		t.Fatal(err)
	}
	if err := world.device.Verify(t.Context(), result.answer.DeviceId, transcript, result.answer.Proof); err != nil {
		t.Fatal(err)
	}
	if world.device.Verify(t.Context(), result.answer.DeviceId, transcript, result.answer.Proof) == nil {
		t.Fatal("a proof verified twice")
	}
	if left := world.pending(""); len(left.Requests) != 0 {
		t.Fatalf("an answered request still waits: %+v", left.Requests[0])
	}
	if outcome, err := world.submit(shown, value, nil); err != nil || outcome != HumanInputClosed {
		t.Fatalf("a second answer ended %q, %v", outcome, err)
	}
}

// A check that fails sends nothing and leaves the call waiting, so the person can try again.
func TestDaemonHumanInputUnverifiedWaitsOn(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	refuse := func(err error) {
		world.provider.stateLock.Lock()
		defer world.provider.stateLock.Unlock()
		world.provider.refuse = err
	}
	results := world.prompt(t.Context())
	waiting, cursor := world.waiting("")
	refuse(errors.New("the person lifted their finger"))
	if outcome, err := world.submit(waiting.Shown(), "synthetic-first", nil); err != nil || outcome != HumanInputUnverified {
		t.Fatalf("an unverified submit ended %q, %v", outcome, err)
	}
	select {
	case result := <-results:
		t.Fatalf("a failed check ended the call: %+v", result)
	default:
	}
	refuse(nil)
	waiting, _ = world.waiting(cursor)
	if outcome, err := world.submit(waiting.Shown(), "synthetic-second", nil); err != nil || outcome != HumanInputSubmitted {
		t.Fatalf("the second try ended %q, %v", outcome, err)
	}
	if result := <-results; result.err != nil || string(result.answer.Values[0]) != "synthetic-second" {
		t.Fatalf("the call was given %v, %v", result.answer, result.err)
	}
}

// The authenticator held, for the tests that act while it is up.
func newTestHeldDaemonHumanWorld(t *testing.T) (*testDaemonHumanWorld, *testHeldPresenceProvider) {
	t.Helper()
	held := &testHeldPresenceProvider{asked: make(chan struct{}), release: make(chan struct{})}
	return newTestDaemonHumanWorld(t, func(provider *testPresenceProvider) PresenceProvider {
		held.testPresenceProvider = provider
		return held
	}), held
}

// A terminal that goes away while the check is up takes its answer with it. The request waits for another.
func TestDaemonHumanInputCallerLeaves(t *testing.T) {
	world, held := newTestHeldDaemonHumanWorld(t)
	results := world.prompt(t.Context())
	waiting, cursor := world.waiting("")
	sessionDone := make(chan struct{})
	left := make(chan error, 1)
	go func() {
		_, err := world.submit(waiting.Shown(), "synthetic-abandoned", sessionDone)
		left <- err
	}()
	<-held.asked
	close(sessionDone)
	if err := <-left; !errors.Is(err, errDaemonEventsSessionEnded) {
		t.Fatalf("the abandoned submit answered %v", err)
	}
	waiting, _ = world.waiting(cursor)
	close(held.release)
	go func() { <-held.asked }()
	if outcome, err := world.submit(waiting.Shown(), "synthetic-kept", nil); err != nil || outcome != HumanInputSubmitted {
		t.Fatalf("the next submit ended %q, %v", outcome, err)
	}
	if result := <-results; result.err != nil || string(result.answer.Values[0]) != "synthetic-kept" {
		t.Fatalf("the call was given %v, %v", result.answer, result.err)
	}
}

// One answer at a time: while the check is up no second one is taken, and Cancel still ends the call with nothing sent.
func TestDaemonHumanInputCancelledWhileChecked(t *testing.T) {
	world, held := newTestHeldDaemonHumanWorld(t)
	results := world.prompt(t.Context())
	waiting, _ := world.waiting("")
	outcomes := make(chan string, 1)
	go func() {
		outcome, err := world.submit(waiting.Shown(), "synthetic-first", nil)
		if err != nil {
			outcome = err.Error()
		}
		outcomes <- outcome
	}()
	<-held.asked
	if view := world.pending(""); len(view.Requests) != 1 || !view.Requests[0].Answering {
		t.Fatalf("a request being answered shows as %+v", view.Requests)
	}
	if outcome, err := world.submit(waiting.Shown(), "synthetic-second", nil); err != nil || outcome != HumanInputAnswering {
		t.Fatalf("a second answer ended %q, %v", outcome, err)
	}
	declined := &DaemonHumanDeclined{}
	if err := world.call(HumanInputsMethodDecline, &DaemonHumanDeclineParams{RequestId: world.request.RequestId}, declined, nil); err != nil || !declined.Declined {
		t.Fatalf("Cancel answered %+v, %v", declined, err)
	}
	if outcome := <-outcomes; outcome != HumanInputClosed {
		t.Fatalf("the cancelled answer ended %q", outcome)
	}
	if result := <-results; result.answer != nil || !errors.Is(result.err, ErrHumanInputDeclined) {
		t.Fatalf("the cancelled call was given %v, %v", result.answer, result.err)
	}
}

// Cancel with no answer under way declines that one call, once.
func TestDaemonHumanInputCancelled(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	results := world.prompt(t.Context())
	world.waiting("")
	for i, want := range []bool{true, false} {
		declined := &DaemonHumanDeclined{}
		if err := world.call(HumanInputsMethodDecline, &DaemonHumanDeclineParams{RequestId: world.request.RequestId}, declined, nil); err != nil || declined.Declined != want {
			t.Fatalf("Cancel %d answered %+v, %v", i, declined, err)
		}
	}
	if result := <-results; result.answer != nil || !errors.Is(result.err, ErrHumanInputDeclined) {
		t.Fatalf("the cancelled call was given %v, %v", result.answer, result.err)
	}
	if _, asserts := world.provider.counts(); asserts != 0 {
		t.Fatal("Cancel asked for the person's presence")
	}
}

// Once presence verified, the call has its answer. A Cancel or a second answer that comes before the call has left the
// dialog changes nothing, and the list no longer shows it.
func TestDaemonHumanInputEndsAsItIsVerified(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	prompt := world.inputs.open(t.Context(), world.request)
	defer world.inputs.close(prompt)
	waiting, _ := world.waiting("")
	outcomes := make(chan string, 1)
	go func() {
		outcome, err := world.submit(waiting.Shown(), "synthetic-verified", nil)
		if err != nil {
			outcome = err.Error()
		}
		outcomes <- outcome
	}()
	attempt := world.inputs.await(prompt)
	if attempt == nil || world.inputs.settle(prompt, attempt, false, nil) != HumanInputSubmitted {
		t.Fatal("a verified answer did not end its request")
	}
	if outcome := <-outcomes; outcome != HumanInputSubmitted {
		t.Fatalf("the verified submit ended %q", outcome)
	}
	declined := &DaemonHumanDeclined{}
	if err := world.call(HumanInputsMethodDecline, &DaemonHumanDeclineParams{RequestId: world.request.RequestId}, declined, nil); err != nil || declined.Declined {
		t.Fatalf("a Cancel after the answer said %+v, %v", declined, err)
	}
	if outcome, err := world.submit(waiting.Shown(), "synthetic-again", nil); err != nil || outcome != HumanInputClosed {
		t.Fatalf("a second answer ended %q, %v", outcome, err)
	}
	if view := world.pending(""); len(view.Requests) != 0 {
		t.Fatalf("the answered request still shows: %+v", view.Requests[0])
	}
}

// Only the request the person read can be answered, and only as its dialog lets them.
func TestDaemonHumanInputTakesOnlyWhatWasShown(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	name := world.request.Fields[0].Label
	world.request.SavedNames = []string{name}
	world.request.SavedFor, world.request.Resembles = map[string]string{name: "https://mirror.example:443"}, "demo.test"
	results := world.prompt(t.Context())
	waiting, cursor := world.waiting("")
	if shown := waiting.Shown(); shown.SavedFor[name] != "https://mirror.example:443" || shown.Resembles != "demo.test" {
		t.Errorf("the dialog reads values saved for %q and a host like %q", shown.SavedFor, shown.Resembles)
	}
	moved := waiting.Shown()
	moved.Destination.Origin = "https://different.example:443"
	other := waiting.Shown()
	other.RequestId = NewId()
	for name, test := range map[string]struct {
		params  *DaemonHumanSubmitParams
		outcome string
	}{
		"another destination": {params: &DaemonHumanSubmitParams{Shown: *moved, Values: [][]byte{[]byte("a")}, Uses: []string{""}}},
		"a missing value":     {params: &DaemonHumanSubmitParams{Shown: *waiting.Shown(), Values: [][]byte{nil}, Uses: []string{""}}},
		"a taken name":        {params: &DaemonHumanSubmitParams{Shown: *waiting.Shown(), Values: [][]byte{[]byte("a")}, Uses: []string{HumanInputSave}}},
		"no use":              {params: &DaemonHumanSubmitParams{Shown: *waiting.Shown(), Values: [][]byte{[]byte("a")}}},
		"another request":     {params: &DaemonHumanSubmitParams{Shown: *other, Values: [][]byte{[]byte("a")}, Uses: []string{""}}, outcome: HumanInputClosed},
	} {
		reply := &DaemonHumanSubmitted{}
		err := world.call(HumanInputsMethodSubmit, test.params, reply, nil)
		if test.outcome == "" && !errors.Is(err, ErrHumanInputField) || test.outcome != "" && (err != nil || reply.Outcome != test.outcome) {
			t.Errorf("%s ended %q, %v", name, reply.Outcome, err)
		}
	}
	if view := world.pending(""); view.Cursor != cursor || len(view.Requests) != 1 || view.Requests[0].Answering {
		t.Fatalf("a refused answer moved the request: %+v", view.Requests)
	}
	if _, asserts := world.provider.counts(); asserts != 0 || len(results) != 0 {
		t.Fatal("a refused answer asked for presence or ended the call")
	}
}

// A call that ends takes its request off every open list, and an answer after that sends nothing.
func TestDaemonHumanInputEndsWithItsCall(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	ctx, cancel := context.WithCancel(t.Context())
	results := world.prompt(ctx)
	waiting, cursor := world.waiting("")
	cancel()
	if view := world.pending(cursor); len(view.Requests) != 0 {
		t.Fatalf("an ended call still asks for %+v", view.Requests[0])
	}
	if result := <-results; result.answer != nil || result.err == nil {
		t.Fatalf("the ended call was given %v", result.answer)
	}
	if outcome, err := world.submit(waiting.Shown(), "synthetic-late", nil); err != nil || outcome != HumanInputClosed {
		t.Fatalf("a late answer ended %q, %v", outcome, err)
	}
}

// A reply holds the oldest requests that fit and counts the rest, the first always in.
func TestDaemonHumanInputReplyBound(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	world.inputs.settings.ReplyByteCount = 1
	first := world.request.RequestId
	for range 3 {
		world.inputs.open(t.Context(), world.request)
		world.request.RequestId = NewId()
	}
	if view := world.pending(""); len(view.Requests) != 1 || view.Requests[0].Request.RequestId != first || view.MoreCount != 2 {
		t.Fatalf("the bounded list holds %d and counts %d more", len(view.Requests), view.MoreCount)
	}
}

// A device whose authenticator is gone, or holds another key than the one it registered, asks nobody.
func TestDaemonHumanInputNeedsItsOwnAuthenticator(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	var provider PresenceProvider
	world.inputs.provider = func() PresenceProvider { return provider }
	if world.device.HumanInputReady() || world.inputs.HumanInputFor(world.sidecar) != nil {
		t.Fatal("a computer with no authenticator can ask")
	}
	other := newTestPresenceProvider(t, bridge.KeyAlg_KEY_ALG_ECDSA_P256_SHA256)
	other.keyIdKeys = map[string]*testPresenceKey{strings.Repeat("00", 32): nil}
	provider = other
	if world.device.HumanInputReady() {
		t.Fatal("an authenticator without this device's key can ask")
	}
	if world.inputs.HumanInputFor(nil) != nil || (*DaemonHumanInputs)(nil).HumanInputFor(world.sidecar) != nil {
		t.Fatal("no device or no queue answers a broker")
	}
}

// A new enrollment starts with nothing the last one's runs kept.
func TestDaemonHumanInputBrokerEndsWithItsEnrollment(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	settings := DefaultHumanInputSettings()
	settings.Host, settings.DeviceId = world.device, world.request.DeviceId
	broker, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	world.inputs.owner, world.inputs.identity, world.inputs.broker = world.sidecar, world.sidecar.Identity(), broker
	if world.inputs.HumanInputFor(world.sidecar) != broker {
		t.Fatal("one enrollment has two brokers")
	}
	broker.stateLock.Lock()
	run, err := broker.runWithLock(world.request.RunId)
	broker.stateLock.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	last := *world.sidecar.Identity()
	last.Generation -= 1
	world.inputs.identity = &last
	if next := world.inputs.HumanInputFor(world.sidecar); next == broker {
		t.Fatal("another enrollment uses the last one's broker")
	}
	if run.ctx.Err() == nil || slices.ContainsFunc(run.key, func(b byte) bool { return b != 0 }) || broker.echoesForRun(world.request.RunId) != nil {
		t.Fatal("the last enrollment's run stayed open")
	}
}

// Nothing under a harness, unconfirmed or off a control session reads a request or answers one.
func TestDaemonHumanInputMethodsArePersonOnly(t *testing.T) {
	world := newTestDaemonHumanWorld(t, nil)
	for name, confirm := range map[string]bool{HumanInputsMethodPending: false, HumanInputsMethodSubmit: true, HumanInputsMethodDecline: true} {
		method := world.methods[name]
		if method == nil || !method.Network || method.Confirm != confirm {
			t.Fatalf("%s is registered as %+v", name, method)
		}
		for i, call := range []*DaemonCall{
			{Sidecar: world.sidecar, Confirmed: true},
			{Sidecar: world.sidecar, Hello: &DaemonHello{Mode: DaemonModeMcp, PeerPid: 4242}, Confirmed: true},
			{Sidecar: world.sidecar, Hello: &DaemonHello{Mode: DaemonModeControl}, Confirmed: true},
			{Sidecar: world.sidecar, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}, Confirmed: true},
			{Sidecar: world.sidecar, Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: 4242}},
		} {
			world.ancestor = i == 3
			if !confirm && i == 4 {
				continue
			}
			if _, err := method.Handler(t.Context(), call); !errors.Is(err, ErrHarnessPersonOnly) {
				t.Errorf("%s took call %d: %v", name, i, err)
			}
		}
	}
	if len(world.methods) != 3 {
		t.Fatalf("%d methods", len(world.methods))
	}
	if err := checkDaemonReply(map[string]any{"nested": []any{&DaemonHumanSubmitParams{Values: [][]byte{[]byte("synthetic")}}}}); err == nil {
		t.Fatal("the reply walk accepts a submit's own params")
	}
	world.ancestor = false
	world.sidecar.host = &testDaemonHumanHost{}
	if err := world.call(HumanInputsMethodPending, &DaemonHumanPendingParams{}, &DaemonHumanPending{}, nil); !errors.Is(err, ErrHumanInputUnavailable) {
		t.Fatalf("a device with no queue answered %v", err)
	}
}

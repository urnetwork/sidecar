//go:build !ios_extension && !sidecar_http && !js

// A feature's question to this device's own model (infer_local_question.go), on the router's test world, which has a
// local engine and a path of every remote kind: the question reaches the engine and no path, it is refused where the
// device has no model or not the whole of one, and it gives way to any other call.

package sidecar

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// An engine that says how far its model's file is.
type testInferFileEngine struct {
	*testInferEngine
	state InferPullFileState
	line  inferQuestionLine
}

// See inferQuestionEngine.
func (self *testInferFileEngine) questionLine() (*inferQuestionLine, *InferSettings, Clock) {
	settings := DefaultInferSettings()
	settings.EngineQuestionRetryInterval = time.Millisecond
	return &self.line, settings, RealClock{}
}

// See inferQuestionEngine.
func (self *testInferFileEngine) localFileState(ctx context.Context, entry *InferCatalogEntry) (InferPullFileState, error) {
	return self.state, nil
}

// A router world whose engine takes questions, its models' files whole.
func testInferQuestionWorld(t *testing.T) (*testInferRouterWorld, *testInferFileEngine) {
	t.Helper()
	world := newTestInferRouterWorld(t, nil)
	engine := &testInferFileEngine{testInferEngine: world.engine, state: InferPullFileWhole}
	world.router.setLocalEngine(engine)
	return world, engine
}

// A synthetic call's messages.
func testInferQuestionMessages() []*InferMessage {
	return []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "a synthetic call"}}}}
}

// The question goes to the local engine alone, with no tool, run, agent or effort, and its answer is the model's text.
func TestInferLocalQuestionStaysOnThisDevice(t *testing.T) {
	world, _ := testInferQuestionWorld(t)
	model, err := world.router.localQuestionModel(t.Context())
	if err != nil || model.Entry.Kind != InferCatalogKindLocal {
		t.Fatalf("the model %+v, %v", model, err)
	}
	answer, err := world.router.askLocalQuestion(t.Context(), model, "Answer yes or no.", "a synthetic list", 16)
	if err != nil || answer != "local" {
		t.Fatalf("answered %q, %v", answer, err)
	}
	calls := world.engine.called()
	if len(calls) != 1 || len(world.tee.calls) != 0 || len(world.direct.calls) != 0 {
		t.Fatalf("%d local calls, %d and %d remote", len(calls), len(world.tee.calls), len(world.direct.calls))
	}
	request := calls[0].Request
	if !request.yields || len(request.Tools) != 0 || request.RunId != nil || request.AgentId != nil || request.MaxOutput != 16 || len(request.Messages) != 2 ||
		request.Messages[0].Role != InferRoleSystem || request.Messages[1].Text() != "a synthetic list" {
		t.Errorf("the request %+v", request)
	}
}

// No remote model is ever asked: not one named as the question's, and not in place of a local one that went away.
func TestInferLocalQuestionNamesNoRemoteModel(t *testing.T) {
	world, _ := testInferQuestionWorld(t)
	model, err := world.router.localQuestionModel(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range catalog.Entries() {
		if entry.Kind == InferCatalogKindLocal || entry.Kind == InferCatalogKindSearch {
			continue
		}
		remote, err := catalog.Resolve(entry.Provider+"-"+entry.Model, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := world.router.askLocalQuestion(t.Context(), remote, "", "a synthetic list", 16); !errors.Is(err, ErrInferLocalNone) {
			t.Errorf("%s was asked: %v", remote.Name, err)
		}
	}
	world.router.setLocalEngine(nil)
	if _, err := world.router.askLocalQuestion(t.Context(), model, "", "a synthetic list", 16); err == nil {
		t.Error("a question was answered with no engine")
	}
	if len(world.engine.called()) != 0 || len(world.tee.calls) != 0 || len(world.direct.calls) != 0 {
		t.Error("a refused question reached a model")
	}
}

// Why a device answers no question: it runs no model, its model's file is not whole, or the engine didn't say.
func TestInferLocalQuestionSaysWhyNoModelAnswers(t *testing.T) {
	world := newTestInferRouterWorld(t, func(world *testInferRouterWorld) { world.engine = nil })
	if _, err := world.router.localQuestionModel(t.Context()); !errors.Is(err, ErrInferLocalNone) {
		t.Errorf("no engine: %v", err)
	}
	world, files := testInferQuestionWorld(t)
	for state, want := range map[InferPullFileState]error{
		InferPullFileAbsent: ErrInferLocalNotWhole, InferPullFilePart: ErrInferLocalNotWhole, InferPullFileWhole: nil,
	} {
		files.state = state
		if _, err := world.router.localQuestionModel(t.Context()); !errors.Is(err, want) {
			t.Errorf("a file that is %s: %v", state, err)
		}
	}
	// only what may read later is unread: a missing engine and a system that runs none stay so
	for err, want := range map[error]error{
		errors.New("a synthetic failure"): ErrInferLocalUnread, ErrInferEngineMissing: ErrInferLocalNone, ErrInferEngineUnconfined: ErrInferLocalNone,
	} {
		world.router.setLocalEngine(&testInferFileEngine{testInferEngine: &testInferEngine{capabilitiesErr: err}})
		if _, got := world.router.localQuestionModel(t.Context()); !errors.Is(got, want) {
			t.Errorf("an engine that says %v: %v", err, got)
		}
	}
	// an engine without a line would run a question before a person's call
	world.router.setLocalEngine(world.engine)
	if _, err := world.router.localQuestionModel(t.Context()); !errors.Is(err, ErrInferLocalNone) {
		t.Errorf("an engine that takes no question: %v", err)
	}
	world.router.setLocalEngine(&testInferFileEngine{testInferEngine: &testInferEngine{
		capabilities: testInferDevice("darwin/arm64", InferDeviceClassDesktop, 1, true, InferAcceleratorGpu),
	}})
	if _, err := world.router.localQuestionModel(t.Context()); !errors.Is(err, ErrInferLocalNone) {
		t.Errorf("a device too small for a model: %v", err)
	}
}

// A failed or cut call is an error and never an answer.
func TestInferLocalQuestionTakesNoAnswerFromAFailure(t *testing.T) {
	world, _ := testInferQuestionWorld(t)
	world.engine.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		emit(&InferEvent{Kind: InferEventStart})
		emit(&InferEvent{Kind: InferEventText, Text: "yes"})
		return newInferError(InferErrorEngineFailed, "a synthetic failure")
	}
	model, err := world.router.localQuestionModel(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if answer, err := world.router.askLocalQuestion(t.Context(), model, "", "a synthetic list", 16); err == nil || answer != "" || inferLocalBusy(err) {
		t.Errorf("a failure answered %q, %v", answer, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	world.engine.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		emit(&InferEvent{Kind: InferEventText, Text: "yes"})
		cancel()
		<-ctx.Done()
		return ctx.Err()
	}
	if answer, err := world.router.askLocalQuestion(ctx, model, "", "a synthetic list", 16); err == nil || answer != "" {
		t.Errorf("a cut call answered %q, %v", answer, err)
	}
}

// The question takes no engine that a call holds, for whichever model, and says that it may be asked again.
func TestInferLocalQuestionGivesWayToACall(t *testing.T) {
	world, engine := testInferQuestionWorld(t)
	running, end := make(chan struct{}), make(chan struct{})
	world.engine.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		close(running)
		<-end
		return testInferAnswer("local")(ctx, call, emit)
	}
	model, err := world.router.localQuestionModel(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	events, err := world.router.Infer(t.Context(), &InferRequest{Model: model.Name, Messages: testInferQuestionMessages()})
	if err != nil {
		t.Fatal(err)
	}
	<-running
	if answer, err := world.router.askLocalQuestion(t.Context(), model, "", "a synthetic list", 16); !inferLocalBusy(err) || answer != "" {
		t.Errorf("a question beside a call answered %q, %v", answer, err)
	}
	close(end)
	testInferDrain(t, events)
	if calls := world.engine.called(); len(calls) != 1 {
		t.Errorf("%d calls reached the engine", len(calls))
	}
	if engine.line.callCount != 0 || engine.line.question != nil {
		t.Error("the line still holds a call")
	}
}

// A call for another model than the question's ends the question and runs, though the engine refuses it for capacity
// until it let go of the question's model. The next question is asked of the model that the call ran on.
func TestInferLocalQuestionLosesTheEngineToAnotherModel(t *testing.T) {
	world, engine := testInferQuestionWorld(t)
	question, err := world.router.localQuestionModel(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := world.router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	other := ""
	for _, entry := range catalog.Entries() {
		if name := entry.Provider + "-" + entry.Model; entry.Kind == InferCatalogKindLocal && entry.Unavailable == "" && entry.Model != question.Entry.Model {
			other = name
		}
	}
	if other == "" {
		t.Fatal("the test's manifest has one model for this device")
	}
	asked := make(chan struct{})
	refusals := atomic.Int32{}
	world.engine.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
		if call.Request.yields {
			emit(&InferEvent{Kind: InferEventStart})
			close(asked)
			// answered at once, with the model still in use
			<-ctx.Done()
			return ctx.Err()
		}
		if refusals.Add(1) <= 3 {
			return newInferError(InferErrorCapacity, "every model runs a call")
		}
		return testInferAnswer("another model")(ctx, call, emit)
	}
	answered := make(chan error, 1)
	go func() {
		_, err := world.router.askLocalQuestion(context.Background(), question, "", "a synthetic list", 16)
		answered <- err
	}()
	<-asked
	events, err := world.router.Infer(t.Context(), &InferRequest{Model: other, Messages: testInferQuestionMessages()})
	if err != nil {
		t.Fatal(err)
	}
	text := ""
	for _, event := range testInferDrain(t, events) {
		if event.Kind == InferEventError {
			t.Fatalf("the person's call was refused: %v", event.Error)
		}
		text += event.Text
	}
	if text != "another model" || refusals.Load() != 4 {
		t.Errorf("the call answered %q after %d tries", text, refusals.Load())
	}
	select {
	case err := <-answered:
		if !inferLocalBusy(err) {
			t.Errorf("the question ended with %v", err)
		}
	case <-time.After(testInferWait):
		t.Fatal("the question did not end")
	}
	if next, err := world.router.localQuestionModel(t.Context()); err != nil || next.Entry.Provider+"-"+next.Entry.Model != other {
		t.Errorf("the next question goes to %+v, %v, not to %s", next, err, other)
	}
	// past the time an engine takes to let go, a refusal is the engine's own and is answered
	engine.line.letGoTime = time.Time{}
	refusals.Store(0)
	events, err = world.router.Infer(t.Context(), &InferRequest{Model: other, Messages: testInferQuestionMessages()})
	if err != nil {
		t.Fatal(err)
	}
	if testInferDrain(t, events); refusals.Load() != 1 {
		t.Errorf("a refusal of the engine's own was asked again: %d tries", refusals.Load())
	}
}

// Another model that runs is as passing as a call that went before; a failure is not.
func TestInferLocalBusy(t *testing.T) {
	for code, want := range map[InferErrorCode]bool{
		InferErrorCanceled: true, InferErrorCapacity: true, InferErrorEngineFailed: false, InferErrorModelRefused: false,
	} {
		if got := inferLocalBusy(newInferError(code, "a synthetic refusal")); got != want {
			t.Errorf("%s: %t", code, got)
		}
	}
}

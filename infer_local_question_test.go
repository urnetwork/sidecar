//go:build !ios_extension && !sidecar_http && !js

// A feature's question to this device's own model (infer_local_question.go), on the router's test world, which has a
// local engine and a path of every remote kind: the question reaches the engine and no path, it is refused where the
// device has no model or not the whole of one, and it gives way to any other call.

package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"
)

// An engine that says how far its model's file is.
type testInferFileEngine struct {
	*testInferEngine
	state InferPullFileState
}

// See inferLocalFileEngine.
func (self *testInferFileEngine) localFileState(ctx context.Context, entry *InferCatalogEntry) (InferPullFileState, error) {
	return self.state, nil
}

// The question goes to the local engine alone, with no tool, run, agent or effort, and its answer is the model's text.
func TestInferLocalQuestionStaysOnThisDevice(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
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
	world := newTestInferRouterWorld(t, nil)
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
	world = newTestInferRouterWorld(t, nil)
	files := &testInferFileEngine{testInferEngine: world.engine}
	for state, want := range map[InferPullFileState]error{
		InferPullFileAbsent: ErrInferLocalNotWhole, InferPullFilePart: ErrInferLocalNotWhole, InferPullFileWhole: nil,
	} {
		files.state = state
		world.router.setLocalEngine(files)
		if _, err := world.router.localQuestionModel(t.Context()); !errors.Is(err, want) {
			t.Errorf("a file that is %s: %v", state, err)
		}
	}
	world.router.setLocalEngine(&testInferEngine{capabilitiesErr: errors.New("a synthetic failure")})
	if _, err := world.router.localQuestionModel(t.Context()); !errors.Is(err, ErrInferLocalUnread) {
		t.Errorf("an engine that doesn't say: %v", err)
	}
	world.router.setLocalEngine(&testInferEngine{capabilities: testInferDevice("darwin/arm64", InferDeviceClassDesktop, 1, true, InferAcceleratorGpu)})
	if _, err := world.router.localQuestionModel(t.Context()); !errors.Is(err, ErrInferLocalNone) {
		t.Errorf("a device too small for a model: %v", err)
	}
}

// A failed or cut call is an error and never an answer.
func TestInferLocalQuestionTakesNoAnswerFromAFailure(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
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

// A call that yields takes no engine another call holds, and is ended for the next call that comes, which then holds
// the engine without waiting behind it.
func TestEngineShareYields(t *testing.T) {
	share := newInferEngineShare(1)
	_, release, err := share.enter(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := share.enter(t.Context(), true); !inferLocalBusy(err) {
		t.Fatalf("a question beside a call: %v", err)
	}
	release()
	callCtx, leave, err := share.enter(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	if callCtx.Err() != nil {
		t.Fatal("ended with nobody waiting")
	}
	granted := make(chan func(), 1)
	go func() {
		if _, release, err := share.enter(context.Background(), false); err == nil {
			granted <- release
		}
	}()
	select {
	case <-callCtx.Done():
	case <-time.After(testInferWait):
		t.Fatal("the question went on while a call waited")
	}
	leave()
	select {
	case release = <-granted:
	case <-time.After(testInferWait):
		t.Fatal("the call got no engine")
	}
	release()
	if share.busy != 0 || len(share.yields) != 0 {
		t.Errorf("%d slots held, %d questions kept", share.busy, len(share.yields))
	}
}

// With a second engine free, a question goes on beside a call.
func TestEngineShareYieldsOnlyForItsEngine(t *testing.T) {
	share := newInferEngineShare(2)
	callCtx, leave, err := share.enter(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer leave()
	_, release, err := share.enter(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if callCtx.Err() != nil {
		t.Error("ended though an engine was free")
	}
}

//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An app's own engine (infer_engine_bundled.go) as the router calls it: the helper's loop in the app's process, over a
// stand-in of LiteRT-LM.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A router whose local engine is the app's own over backend, on an Android phone of 8 GiB.
func newTestInferBundledRouter(t *testing.T, backend *testInferEngineBackend) (*inferRouter, *inferHostEngine) {
	t.Helper()
	settings := DefaultInferSettings()
	host, err := newInferBundledHost(&InferBundledHostArgs{LibraryPath: "liblitert-lm.so", MemoryByteCount: 8 * inferGibByteCount, Settings: settings}, backend, "android/arm64")
	if err != nil {
		t.Fatal(err)
	}
	router, err := newInferRouter(&inferRouterArgs{Settings: settings, Manifest: testInferManifest(), Checker: &testInferPassChecker{}})
	if err != nil {
		t.Fatal(err)
	}
	engine := newInferHostEngine(&inferHostEngineArgs{Host: host, Models: testInferHostFiles("gemma-4-e2b", "android/arm64"), Settings: settings})
	router.setLocalEngine(engine)
	t.Cleanup(engine.close)
	return router, engine
}

// A call answers through the app's own engine, with one start and one end, and the run's next call goes on in the
// conversation the engine holds.
func TestBundledEngineAnswersAndGoesOn(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineEcho}
	router, engine := newTestInferBundledRouter(t, backend)
	runId := NewId()
	request := testInferRequest("local-gemma-4-e2b-off", "")
	request.RunId = &runId
	want := []InferEventKind{InferEventStart, InferEventText, InferEventUsage, InferEventEnd}
	events, err := router.Infer(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	all := testInferDrain(t, events)
	// its two texts arrive as one where the reader was behind
	if kinds := testInferKinds(all); !slices.Equal(slices.Compact(slices.Clone(kinds)), want) || testInferText(all) != "echo: hello" {
		t.Fatalf("events %v, text %q", kinds, testInferText(all))
	}
	next := *request
	next.Messages = append(slices.Clone(request.Messages),
		&InferMessage{Role: InferRoleAssistant, Parts: []*InferPart{{Kind: InferPartText, Text: "echo: hello"}}},
		&InferMessage{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "again"}}})
	if events, err = router.Infer(t.Context(), &next); err != nil {
		t.Fatal(err)
	}
	if all := testInferDrain(t, events); testInferText(all) != "echo: again" {
		t.Fatalf("the second call answered %q, events %v", testInferText(all), testInferKinds(all))
	}
	engine.close()
	path := testInferManifest().Model("gemma-4-e2b").Files[0].Sha256
	if recorded := backend.recorded(); !slices.Equal(recorded, []string{"load " + path, "open 0 plain 0", "send plain", "send plain", "close", "unload 0"}) {
		t.Fatalf("the engine did %v", recorded)
	}
}

// Two runs in an app, with a salt each as the Harness records it, start from one opening, and get their own answers. A phone
// keeps one opening, so another run's takes its place.
func TestBundledEngineKeepsAnOpening(t *testing.T) {
	backend := &testInferEngineBackend{answer: testInferEngineRecall}
	router, _ := newTestInferBundledRouter(t, backend)
	for i, name := range []string{"club", "club", "other", "club"} {
		line, err := NewInferCacheSalt(nil)
		if err != nil {
			t.Fatal(err)
		}
		runId, agentId := NewId(), NewId()
		request := testInferRequest("local-gemma-4-e2b-off", "")
		request.RunId, request.AgentId = &runId, &agentId
		request.Messages = append([]*InferMessage{{Role: InferRoleSystem, Parts: []*InferPart{{Kind: InferPartText, Text: inferCacheSaltText(line, name+testInferOpeningWords)}}}}, request.Messages...)
		events, err := router.Infer(t.Context(), request)
		if err != nil {
			t.Fatal(err)
		}
		_, mark := inferEngineRequestOf(request)
		if text, want := testInferText(testInferDrain(t, events)), name+": "+mark+"\nhello"; text != want {
			t.Errorf("run %d was answered %q, want %q", i, text, want)
		}
	}
	kept := slices.DeleteFunc(backend.recorded(), func(event string) bool {
		return !strings.HasPrefix(event, "read ") && !strings.HasPrefix(event, "drop ")
	})
	if want := []string{"read 0 club", "drop club", "read 0 other", "drop other", "read 0 club"}; !slices.Equal(kept, want) {
		t.Errorf("the engine kept %q, want %q", kept, want)
	}
}

// The device the app's engine reports: a phone that computes on its processor, offered the models of its memory.
func TestBundledEngineReportsItsDevice(t *testing.T) {
	_, engine := newTestInferBundledRouter(t, &testInferEngineBackend{})
	device, err := engine.Capabilities(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if device.Platform != "android/arm64" || device.Class != InferDeviceClassPhone || device.MemoryByteCount != 8*inferGibByteCount ||
		!slices.Equal(device.Accelerators, []InferAccelerator{InferAcceleratorCpu}) {
		t.Fatalf("the device reads %+v", device)
	}
	for _, args := range []*InferBundledHostArgs{nil, {MemoryByteCount: 1}, {LibraryPath: "liblitert-lm.so"}} {
		if _, err := newInferBundledHost(args, &testInferEngineBackend{}, "android/arm64"); err == nil {
			t.Errorf("%+v made an engine", args)
		}
	}
}

// A canceled call answers at once, stops the engine and drops its conversation, and the next call opens another.
func TestBundledEngineCancels(t *testing.T) {
	sending := make(chan struct{}, 1)
	backend := &testInferEngineBackend{}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
		if message.Content[0].Text == "hello" {
			sending <- struct{}{}
			<-conversation.canceled
			return nil, errInferEngineCanceled
		}
		return testInferEngineEcho(conversation, message, chunk)
	}
	router, _ := newTestInferBundledRouter(t, backend)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	events, err := router.Infer(ctx, testInferRequest("local-gemma-4-e2b-off", ""))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-sending:
	case <-time.After(testInferWait):
		t.Fatal("the engine was never asked")
	}
	cancel()
	all := testInferDrain(t, events)
	if last := all[len(all)-1]; last.Kind != InferEventError || last.Error.Code != InferErrorCanceled {
		t.Fatalf("a canceled call ended %+v", last)
	}
	next := testInferRequest("local-gemma-4-e2b-off", "")
	next.Messages = []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "after"}}}}
	if events, err = router.Infer(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	if all := testInferDrain(t, events); testInferText(all) != "echo: after" {
		t.Fatalf("the call after a cancel: %q, %v", testInferText(all), testInferKinds(all))
	}
	recorded := strings.Join(backend.recorded(), ", ")
	if !strings.Contains(recorded, "send plain, cancel, close, open 0 plain 0, send plain") {
		t.Fatalf("the engine did %s", recorded)
	}
}

// A model let go under a call is freed only once the call it stops has ended, never under it.
func TestBundledEngineUnloadWaitsForItsCall(t *testing.T) {
	sending, release := make(chan struct{}), make(chan struct{})
	backend := &testInferEngineBackend{}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
		close(sending)
		<-conversation.canceled
		<-release
		return nil, errInferEngineCanceled
	}
	host, err := newInferBundledHost(&InferBundledHostArgs{LibraryPath: "liblitert-lm.so", MemoryByteCount: 8 * inferGibByteCount}, backend, "ios/arm64")
	if err != nil {
		t.Fatal(err)
	}
	handle, err := host.Load("/models/a", `{"backend":"cpu","max_token_count":1024}`)
	if err != nil {
		t.Fatal(err)
	}
	listener := &testInferBundledListener{events: make(chan string, 16)}
	request := `{"conversation":"a","effort":"off","messages":[{"role":"user","parts":[{"kind":"text","text":"hello"}]}]}`
	generated := make(chan error, 1)
	go func() { generated <- host.Generate(handle, request, listener) }()
	<-sending
	if err := host.Generate(handle, request, listener); err == nil {
		t.Error("a second call ran on a model that runs one")
	}
	host.Unload(handle)
	if slices.Contains(backend.recorded(), "unload 0") {
		t.Fatal("the model was freed under its call")
	}
	close(release)
	if err := <-generated; err != nil {
		t.Fatal(err)
	}
	if event := <-listener.events; !strings.Contains(event, `"canceled"`) || len(listener.events) != 0 {
		t.Fatalf("the stopped call told %s and %d more", event, len(listener.events))
	}
	// a load waits for the free
	if _, err := host.Load("/models/b", `{"backend":"cpu","max_token_count":1024}`); err != nil {
		t.Fatal(err)
	}
	recorded := backend.recorded()
	if freed, loaded := slices.Index(recorded, "unload 0"), slices.Index(recorded, "load b"); freed < 0 || loaded < freed {
		t.Fatalf("the engine did %v", recorded)
	}
	if err := host.Generate(handle, request, listener); err != nil {
		t.Fatal(err)
	}
	if event := <-listener.events; !strings.Contains(event, `"error"`) {
		t.Fatalf("a call on a freed model told %s", event)
	}
}

// A model that takes more memory than the system leaves the app isn't loaded: the system would end the app.
func TestBundledEngineLoadNeedsItsMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "model")
	if err := os.WriteFile(path, make([]byte, 64), 0o600); err != nil {
		t.Fatal(err)
	}
	backend := &testInferEngineBackend{answer: testInferEngineEcho}
	host, err := newInferBundledHost(&InferBundledHostArgs{LibraryPath: "liblitert-lm.so", MemoryByteCount: 8 * inferGibByteCount}, backend, "ios/arm64")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		available int64
		loads     bool
	}{{available: 63}, {available: 64, loads: true}, {available: 0, loads: true}} {
		host.freeMemory = func() int64 { return c.available }
		_, err := host.Load(path, `{"backend":"cpu","max_token_count":1024}`)
		if c.loads != (err == nil) || !c.loads && InferErrorCodeOf(err) != InferErrorCapacity {
			t.Errorf("with %d bytes left the load said %v", c.available, err)
		}
	}
	if recorded := backend.recorded(); len(recorded) != 2 {
		t.Errorf("the engine did %v", recorded)
	}
}

// Keeps each event it is told.
type testInferBundledListener struct {
	events chan string
}

// See SidecarLocalInferenceListener.
func (self *testInferBundledListener) OnEvent(eventJson string) {
	self.events <- eventJson
}

// The Linux and Windows apps' core has no binding: they run ur-engine.
func TestBundledEngineOnlyWhereAnAppCarriesOne(t *testing.T) {
	_, err := NewInferBundledHost(&InferBundledHostArgs{LibraryPath: "liblitert-lm.so", MemoryByteCount: inferGibByteCount})
	if built := newInferBundledBackend() != nil; built != (err == nil) {
		t.Fatalf("a build with the binding %t made a host: %v", built, err)
	}
}

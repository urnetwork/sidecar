//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// The environment variable that makes this test binary an engine helper, naming what its stand-in does.
const testInferEngineHelperVariable = "UR_TEST_INFER_ENGINE_HELPER"

// Not a test: InferEngineProcess's tests start this binary as ur-engine with -test.run naming it, and it serves the
// helper's protocol over the stand-in, then exits. A message "crash" ends the process mid-stream; "block" waits for its
// cancel; any other is echoed. test_environment answers the process's whole environment.
func TestInferEngineHelperProcess(t *testing.T) {
	if os.Getenv(testInferEngineHelperVariable) == "" {
		return
	}
	backend := &testInferEngineBackend{}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
		switch message.Content[0].Text {
		case "crash":
			chunk(&inferEngineChunk{Text: "partial"})
			os.Exit(3)
		case "block":
			chunk(&inferEngineChunk{Text: "waiting"})
			<-conversation.canceled
			return nil, errInferEngineCanceled
		}
		return testInferEngineEcho(conversation, message, chunk)
	}
	methods := map[string]InferEngineMethod{
		"test_environment": func(ctx context.Context, params json.RawMessage) (json.RawMessage, error) {
			return json.Marshal(os.Environ())
		},
	}
	if err := inferEngineHelperServe(context.Background(), os.Stdin, os.Stdout, backend, methods, DefaultInferSettings()); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// A desktop engine whose helper is this test binary, over a manifest of one model whose files are pulled, and the
// call that runs it.
type testInferEngineProcessWorld struct {
	process *InferEngineProcess
	call    *InferCall
	model   string
}

// The world on this platform; skips a platform no engine is built for.
func newTestInferEngineProcessWorld(t *testing.T, pulled bool) *testInferEngineProcessWorld {
	t.Helper()
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if !slices.Contains(inferDesktopPlatforms, platform) {
		t.Skipf("no engine runs on %s", platform)
	}
	engineDirectory, modelDirectory, stateDirectory := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(directory string, name string, content string) InferManifestFile {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		file := testInferManifestFile(name, int64(len(content)))
		file.Sha256 = testInferSha256(content)
		return file
	}
	library := write(engineDirectory, "liblitert-lm.bin", "engine library")
	modelFile := write(modelDirectory, "test-model.litertlm", "model weights")
	// the model's whole file as its pull marks it, found by its SHA-256 (InferPull.WholePath)
	files := &testInferModelFiles{paths: map[string]string{}}
	if pulled {
		files.paths[modelFile.Sha256] = filepath.Join(modelDirectory, modelFile.Name)
	} else {
		os.Remove(filepath.Join(modelDirectory, modelFile.Name))
	}
	model := testInferManifestModel("test-model", 1, 32*1024)
	model.Files = []*InferManifestModelFile{{InferManifestFile: modelFile, IndexSha256: testInferSha256("model weights index")}}
	manifest := &InferManifest{
		Version: 1,
		Engines: []*InferManifestEngine{{Platform: platform, Version: "v0.19.1", Libraries: []*InferManifestFile{&library}}},
		Models:  []*InferManifestModel{model},
	}
	device := testInferDevice(platform, InferDeviceClassDesktop, 64, false)
	process, err := NewInferEngineProcess(&InferEngineProcessArgs{
		HelperPath:      os.Args[0],
		HelperArgs:      []string{"-test.run=^TestInferEngineHelperProcess$"},
		HelperEnv:       []string{testInferEngineHelperVariable + "=on"},
		EngineDirectory: engineDirectory,
		ModelDirectory:  modelDirectory,
		StateDirectory:  stateDirectory,
		Models:          files,
		Manifest:        manifest,
		Capabilities:    device,
	})
	if err != nil {
		t.Fatal(err)
	}
	// the stand-in helper serves the protocol unconfined, whatever this host's kernel offers; confinement's own tests
	// are infer_engine_confine*_test.go's
	process.confineAvailable = func() error { return nil }
	t.Cleanup(process.Close)
	catalog, err := NewInferLocalCatalog(manifest, device, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	resolution, err := catalog.Resolve("local-test-model-off", "")
	if err != nil {
		t.Fatal(err)
	}
	return &testInferEngineProcessWorld{
		process: process,
		call:    &InferCall{Entry: resolution.Entry, Effort: resolution.Effort, Name: resolution.Name},
		model:   "local-test-model-off",
	}
}

// Events a Generate emits, kept for the test.
type testInferEmitted struct {
	stateLock sync.Mutex
	events    []*InferEvent
	// closed at the first event of kind first
	first     chan struct{}
	firstKind InferEventKind
	firstOnce sync.Once
}

// See InferEmit.
func (self *testInferEmitted) emit(event *InferEvent) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.events = append(self.events, event)
	if self.first != nil && event.Kind == self.firstKind {
		self.firstOnce.Do(func() {
			close(self.first)
		})
	}
}

// What was emitted.
func (self *testInferEmitted) all() []*InferEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.events)
}

// A call of world's model with one user message.
func (self *testInferEngineProcessWorld) callWith(text string) *InferCall {
	call := *self.call
	agentId := NewId()
	call.Request = &InferRequest{Model: self.model, Messages: []*InferMessage{testInferUserMessage(text)}, AgentId: &agentId}
	return &call
}

// A call runs on the model's helper process: start once it holds an engine, the answer, its usage; a second call reuses
// the helper, one a loaded model.
func TestEngineProcessGeneratesOnItsHelper(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	for _, text := range []string{"hello", "again"} {
		emitted := &testInferEmitted{}
		if err := world.process.Generate(context.Background(), world.callWith(text), emitted.emit); err != nil {
			t.Fatal(err)
		}
		if testInferText(emitted.all()) != "echo: "+text || testInferKinds(emitted.all())[0] != InferEventStart {
			t.Errorf("answered %v %q", testInferKinds(emitted.all()), testInferText(emitted.all()))
		}
	}
	if len(world.process.models) != 1 {
		t.Errorf("%d helpers for one model", len(world.process.models))
	}
}

// A helper that crashes mid-call answers engine_failed, and the daemon runs on: the model's next call starts a new
// helper and is answered.
func TestEngineHelperCrashAnswersEngineFailed(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	emitted := &testInferEmitted{}
	err := world.process.Generate(context.Background(), world.callWith("crash"), emitted.emit)
	if code := InferErrorCodeOf(err); code != InferErrorEngineFailed {
		t.Fatalf("a crashed helper answered %v", err)
	}
	emitted = &testInferEmitted{}
	if err := world.process.Generate(context.Background(), world.callWith("after"), emitted.emit); err != nil {
		t.Fatalf("the next call: %v", err)
	}
	if testInferText(emitted.all()) != "echo: after" {
		t.Errorf("the next call answered %q", testInferText(emitted.all()))
	}
}

// A canceled call returns at once, and its engine is free again once the helper has stopped it: the next call runs.
func TestEngineProcessCancelReturnsAtOnce(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	// one engine, so the next call runs only once the canceled one has given it back
	world.process.settings.EngineInstanceMaxCount = 1
	ctx, cancel := context.WithCancel(context.Background())
	emitted := &testInferEmitted{first: make(chan struct{}), firstKind: InferEventText}
	returned := make(chan error, 1)
	go func() {
		returned <- world.process.Generate(ctx, world.callWith("block"), emitted.emit)
	}()
	select {
	case <-emitted.first:
	case <-time.After(testInferWait):
		t.Fatal("the call did not start")
	}
	cancel()
	select {
	case err := <-returned:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the canceled call returned %v", err)
		}
	case <-time.After(testInferWait):
		t.Fatal("the canceled call did not return")
	}
	next := &testInferEmitted{}
	if err := world.process.Generate(context.Background(), world.callWith("next"), next.emit); err != nil {
		t.Fatalf("the next call: %v", err)
	}
	if testInferText(next.all()) != "echo: next" {
		t.Errorf("the next call answered %q", testInferText(next.all()))
	}
}

// Two models asked at once on a device whose memory holds one: the second is refused capacity while the first answers,
// and loads in its place once the first is idle, so no two are ever loaded past the memory. A device that holds both
// keeps both.
func TestEngineProcessLoadsWhatTheMemoryHolds(t *testing.T) {
	for _, both := range []bool{false, true} {
		world := newTestInferEngineProcessWorld(t, true)
		world.process.settings.EngineInstanceMaxCount = 1
		device := world.process.capabilities.MemoryByteCount
		// the second model shares the first's directory, under a file of its own
		other := *world.call.Entry
		other.Local = other.Local.clone()
		content := "other weights"
		file := other.Local.Files[0]
		file.Name, file.ByteCount, file.Sha256 = "other-model.litertlm", int64(len(content)), testInferSha256(content)
		path := filepath.Join(world.process.modelDirectory, file.Name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		files := world.process.modelFiles.(*testInferModelFiles)
		files.paths[file.Sha256] = path
		world.call.Entry.Local.MinMemoryByteCount, other.Local.MinMemoryByteCount = device/2, device/2
		if !both {
			other.Local.MinMemoryByteCount += 1
		}
		otherCall := func(text string) *InferCall {
			call := world.callWith(text)
			call.Entry = &other
			return call
		}

		ctx, cancel := context.WithCancel(context.Background())
		emitted := &testInferEmitted{first: make(chan struct{}), firstKind: InferEventText}
		returned := make(chan error, 1)
		go func() {
			returned <- world.process.Generate(ctx, world.callWith("block"), emitted.emit)
		}()
		select {
		case <-emitted.first:
		case <-time.After(testInferWait):
			t.Fatal("the first model's call did not start")
		}
		err := world.process.Generate(context.Background(), otherCall("beside"), (&testInferEmitted{}).emit)
		if both && err != nil || !both && InferErrorCodeOf(err) != InferErrorCapacity {
			t.Errorf("the second model's call beside the first, room for both %t: %v", both, err)
		}
		cancel()
		select {
		case <-returned:
		case <-time.After(testInferWait):
			t.Fatal("the first model's call did not return")
		}
		// one more call holds the first model's only engine, so it returns once the canceled call has given it back
		if err := world.process.Generate(context.Background(), world.callWith("idle"), (&testInferEmitted{}).emit); err != nil {
			t.Fatal(err)
		}
		next := &testInferEmitted{}
		if err := world.process.Generate(context.Background(), otherCall("next"), next.emit); err != nil || testInferText(next.all()) != "echo: next" {
			t.Errorf("the second model with the first idle, room for both %t: %q, %v", both, testInferText(next.all()), err)
		}
		want := 1
		if both {
			want = 2
		}
		if len(world.process.models) != want {
			t.Errorf("%d models are loaded, want %d", len(world.process.models), want)
		}
	}
}

func TestEngineProcessCloseEndsActiveCall(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	ctx, cancel := context.WithTimeout(t.Context(), 2*testInferWait)
	defer cancel()
	emitted := &testInferEmitted{first: make(chan struct{}), firstKind: InferEventText}
	returned := make(chan error, 1)
	go func() {
		returned <- world.process.Generate(ctx, world.callWith("block"), emitted.emit)
	}()
	select {
	case <-emitted.first:
	case <-ctx.Done():
		t.Fatal("the active request never reached the helper")
	}
	world.process.Close()
	select {
	case err := <-returned:
		if code := InferErrorCodeOf(err); code != InferErrorCanceled {
			t.Fatalf("closing the engine ended its active request with %v", err)
		}
	case <-ctx.Done():
		t.Fatal("the active request stayed open after the engine closed")
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("request context ended during engine close: %v", err)
	}
	if text := testInferText(emitted.all()); text != "waiting" {
		t.Fatalf("the interrupted request emitted %q", text)
	}
	after := &testInferEmitted{}
	err := world.process.Generate(ctx, world.callWith("after close"), after.emit)
	if InferErrorCodeOf(err) != InferErrorEngineFailed || len(after.all()) != 0 {
		t.Fatalf("request on closed engine returned %v with events %v", err, testInferKinds(after.all()))
	}
}

// The helper gets the environment its args name and nothing of the daemon's.
func TestEngineProcessPassesOnlyItsEnvironment(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	t.Setenv("UR_TEST_INFER_ENGINE_SECRET", "a value the helper must not see")
	environment := []string{}
	if err := world.process.Call(context.Background(), "test_environment", struct{}{}, &environment); err != nil {
		t.Fatal(err)
	}
	for _, variable := range environment {
		name, _, _ := strings.Cut(variable, "=")
		confinement := []string{inferEngineEnvEngineDirectory, inferEngineEnvModelDirectory, inferEngineEnvDeniedDirectory}
		if name != testInferEngineHelperVariable && !slices.Contains(confinement, name) &&
			!(runtime.GOOS == "windows" && strings.EqualFold(name, "SYSTEMROOT")) {
			t.Errorf("the helper sees %s", name)
		}
	}
	if err := world.process.Call(context.Background(), inferEngineMethodLoad, struct{}{}, nil); err == nil {
		t.Error("Call ran a built-in method")
	}
}

// A model whose file is not on the device is refused, the person told to pull it, and no helper starts.
func TestEngineProcessRefusesAModelNotPulled(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, false)
	err := world.process.Generate(context.Background(), world.callWith("hello"), (&testInferEmitted{}).emit)
	if code := InferErrorCodeOf(err); code != InferErrorModelRefused || !strings.Contains(err.Error(), "pull") {
		t.Errorf("a model not pulled: %v", err)
	}
	if len(world.process.models) != 0 {
		t.Error("a helper started for a model not pulled")
	}
}

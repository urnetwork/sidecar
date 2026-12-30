//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// The one that names a file the stand-in writes each load's library to.
const testInferEngineLoadsVariable = "UR_TEST_INFER_ENGINE_LOADS"

// Not a test: InferEngineProcess's tests start this binary as ur-engine with -test.run naming it, and it serves the
// helper's protocol over the stand-in, then exits. A message "crash" ends the process mid-stream; "block" waits for its
// cancel; any other is echoed. test_environment answers the process's whole environment.
func TestInferEngineHelperProcess(t *testing.T) {
	switch os.Getenv(testInferEngineHelperVariable) {
	case "":
		return
	case "refuse":
		// as a helper that could not confine itself
		os.Exit(1)
	case "silent":
		io.Copy(io.Discard, os.Stdin)
		os.Exit(0)
	}
	backend := &testInferEngineBackend{}
	if path := os.Getenv(testInferEngineLoadsVariable); path != "" {
		backend.loading = func(params *inferEngineLoadParams) {
			if err := os.WriteFile(path, []byte(params.Libraries[0].Path), 0o600); err != nil {
				os.Exit(1)
			}
		}
	}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
		switch message.Content[0].Text {
		case "crash":
			chunk(&inferEngineChunk{Text: "partial"})
			fmt.Fprintln(os.Stderr, "could not go on with: crash")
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
	process  *InferEngineProcess
	manifest *InferManifest
	call     *InferCall
	model    string
	// the engine's library, as the release has it
	library string
}

// The world on this platform; skips a platform no engine is built for.
func newTestInferEngineProcessWorld(t *testing.T, pulled bool) *testInferEngineProcessWorld {
	t.Helper()
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if !slices.Contains(inferDesktopPlatforms, platform) {
		t.Skipf("no engine runs on %s", platform)
	}
	releaseDirectory, engineDirectory, modelDirectory, stateDirectory := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	write := func(directory string, name string, content string) InferManifestFile {
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		file := testInferManifestFile(name, int64(len(content)))
		file.Sha256 = testInferSha256(content)
		return file
	}
	library := write(releaseDirectory, "liblitert-lm.bin", "engine library")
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
		Engines: []*InferManifestEngine{{Platform: platform, Version: "v0.19.1", Libraries: []*InferManifestEngineFile{{Name: library.Name, ByteCount: library.ByteCount, Sha256: library.Sha256}}}},
		Models:  []*InferManifestModel{model},
	}
	device := testInferDevice(platform, InferDeviceClassDesktop, 64, false)
	process, err := NewInferEngineProcess(&InferEngineProcessArgs{
		HelperPath:       os.Args[0],
		LibraryDirectory: releaseDirectory,
		HelperArgs:       []string{"-test.run=^TestInferEngineHelperProcess$"},
		HelperEnv:        []string{testInferEngineHelperVariable + "=on"},
		EngineDirectory:  engineDirectory,
		ModelDirectory:   modelDirectory,
		StateDirectory:   stateDirectory,
		Models:           files,
		Manifest:         manifest,
		Capabilities:     device,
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
		process:  process,
		manifest: manifest,
		call:     &InferCall{Entry: resolution.Entry, Effort: resolution.Effort, Name: resolution.Name},
		model:    "local-test-model-off",
		library:  filepath.Join(releaseDirectory, library.Name),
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

// The engine's library is a file of ur's download, and one that was changed on the disk since is never loaded: the call
// answers engine_failed and says which file it is. The file the release came with loads.
func TestEngineProcessLoadsNoLibraryChangedOnTheDisk(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	loads := filepath.Join(t.TempDir(), "loads")
	world.process.helperEnv = append(world.process.helperEnv, testInferEngineLoadsVariable+"="+loads)
	whole, err := os.ReadFile(world.library)
	if err != nil {
		t.Fatal(err)
	}
	// of the same size, so nothing but its bytes tells it
	changed := slices.Clone(whole)
	changed[len(changed)/2] ^= 1
	if err := os.WriteFile(world.library, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	emitted := &testInferEmitted{}
	err = world.process.Generate(t.Context(), world.callWith("hello"), emitted.emit)
	if code := InferErrorCodeOf(err); code != InferErrorEngineFailed || !strings.Contains(err.Error(), world.library+" is not the file its SHA-256 names") {
		t.Errorf("with a changed library: %v", err)
	}
	if text := testInferText(emitted.all()); text != "" {
		t.Errorf("a changed library answered %q", text)
	}
	if loaded, err := os.ReadFile(loads); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a changed library was loaded: %q, %v", loaded, err)
	}
	if err := os.WriteFile(world.library, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := world.process.Generate(t.Context(), world.callWith("hello"), emitted.emit); err != nil {
		t.Fatalf("with the release's own library: %v", err)
	}
	if loaded, err := os.ReadFile(loads); err != nil || string(loaded) != world.library {
		t.Errorf("the engine loaded %q, %v", loaded, err)
	}
}

// An engine whose library is not beside the helper is one that is not whole: the device lists no local model, with that
// reason, and no helper starts.
func TestEngineProcessNeedsItsLibrary(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	if err := os.Remove(world.library); err != nil {
		t.Fatal(err)
	}
	if _, err := world.process.Capabilities(t.Context()); !errors.Is(err, ErrInferEngineMissing) || !strings.Contains(err.Error(), filepath.Base(world.library)) {
		t.Errorf("without its library: %v", err)
	}
	if err := world.process.Generate(t.Context(), world.callWith("hello"), (&testInferEmitted{}).emit); err == nil || len(world.process.models) != 0 {
		t.Errorf("without its library a call answered %v on %d helpers", err, len(world.process.models))
	}
}

// A graphics chip counts only where the release's library computes on it.
func TestEngineProcessCountsAGraphicsChipItsLibraryUses(t *testing.T) {
	for _, gpu := range []bool{false, true} {
		confinement, manifest := testInferEngineConfinement(t), testInferManifest()
		manifest.Engine("darwin/arm64").Gpu = gpu
		process, err := NewInferEngineProcess(&InferEngineProcessArgs{
			HelperPath:      os.Args[0],
			EngineDirectory: confinement.EngineDirectory,
			ModelDirectory:  confinement.ModelDirectory,
			StateDirectory:  confinement.DeniedDirectory,
			Manifest:        manifest,
			Capabilities:    testInferDevice("darwin/arm64", InferDeviceClassDesktop, 64, true, InferAcceleratorCpu, InferAcceleratorGpu),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer process.Close()
		process.confineAvailable = func() error { return nil }
		process.confinement.LibraryPaths = nil
		device, err := process.Capabilities(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(device.Accelerators, InferAcceleratorGpu); got != gpu {
			t.Errorf("a library that computes on the chip: %t, and the device has one: %t", gpu, got)
		}
	}
}

// A helper that crashes mid-call answers engine_failed, and the daemon runs on: the model's next call starts a new
// helper and is answered. The log says how much the helper wrote to its stderr, never what: it could be a person's text.
func TestEngineHelperCrashAnswersEngineFailed(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	log := &testCalendarLinkLogger{}
	world.process.log = log
	emitted := &testInferEmitted{}
	err := world.process.Generate(context.Background(), world.callWith("crash"), emitted.emit)
	if code := InferErrorCodeOf(err); code != InferErrorEngineFailed {
		t.Fatalf("a crashed helper answered %v", err)
	}
	if lines := log.text(); !strings.Contains(lines, " bytes on its stderr") || strings.Contains(lines, "go on with") {
		t.Errorf("the log says %q", lines)
	}
	emitted = &testInferEmitted{}
	if err := world.process.Generate(context.Background(), world.callWith("after"), emitted.emit); err != nil {
		t.Fatalf("the next call: %v", err)
	}
	if testInferText(emitted.all()) != "echo: after" {
		t.Errorf("the next call answered %q", testInferText(emitted.all()))
	}
}

// A request past the protocol's bound is one that the conversation is too long for, which its caller compacts: the helper
// and the model in it stay.
func TestEngineProcessRefusesARequestPastItsBound(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	world.process.settings.EngineRequestMaxByteCount = 64 * 1024
	helpers := func() []*inferEngineHelperProcess {
		helpers := []*inferEngineHelperProcess{}
		for _, model := range world.process.models {
			helpers = append(helpers, model.helper)
		}
		return helpers
	}
	emitted := &testInferEmitted{}
	if err := world.process.Generate(context.Background(), world.callWith("before"), emitted.emit); err != nil {
		t.Fatal(err)
	}
	before := helpers()
	err := world.process.Generate(context.Background(), world.callWith(strings.Repeat("a", 64*1024)), emitted.emit)
	if code := InferErrorCodeOf(err); code != InferErrorContextLength {
		t.Fatalf("a request past the bound answered %v", err)
	}
	if err := world.process.Generate(context.Background(), world.callWith("after"), emitted.emit); err != nil {
		t.Fatalf("the next call: %v", err)
	}
	if len(before) != 1 || !slices.Equal(helpers(), before) || before[0].ended() {
		t.Errorf("the helper did not stay")
	}
}

// The daemon's look at its helper: one that answers changes nothing; one that ends at its start, as where a sandbox
// refuses a step of the confinement, or that the system does not run, leaves this device with no model of its own, each
// with its reason; and one that did not answer in time is looked at again for the next caller.
func TestEngineProcessCheckSaysWhetherAHelperRuns(t *testing.T) {
	// a read that comes while the look runs waits for it here
	newWorld := func(helper string) *testInferEngineProcessWorld {
		world := newTestInferEngineProcessWorld(t, true)
		world.process.settings.EngineCheckTimeout = testInferWait
		world.process.settings.EngineCheckWaitTimeout = testInferWait
		world.process.helperEnv = []string{testInferEngineHelperVariable + "=" + helper}
		return world
	}
	world := newWorld("on")
	world.process.Check()
	if _, err := world.process.Capabilities(t.Context()); err != nil {
		t.Errorf("a helper that answers: %v", err)
	}

	world = newWorld("refuse")
	world.process.Check()
	if _, err := world.process.Capabilities(t.Context()); inferLocalNoneOf(err) != InferLocalNoneSystem {
		t.Errorf("a helper that ends at its start: %v", err)
	}

	world = newWorld("on")
	world.process.helperPath = filepath.Join(world.process.modelDirectory, "no-program")
	if err := os.WriteFile(world.process.helperPath, []byte("no program"), 0o600); err != nil {
		t.Fatal(err)
	}
	world.process.Check()
	if _, err := world.process.Capabilities(t.Context()); inferLocalNoneOf(err) != InferLocalNoneUnsupported {
		t.Errorf("a program that the system does not run: %v", err)
	}

	world = newWorld("silent")
	world.process.settings.EngineCheckWaitTimeout = time.Millisecond
	world.process.Check()
	if _, err := world.process.Capabilities(t.Context()); err == nil || inferLocalNoneOf(err) != InferLocalNoneUnread {
		t.Errorf("a read while the look runs: %v", err)
	}
	world.process.Close()

	world = newWorld("silent")
	world.process.settings.EngineCheckTimeout = time.Millisecond
	world.process.Check()
	<-world.process.checked
	world.process.settings.EngineCheckTimeout = testInferWait
	world.process.helperEnv = []string{testInferEngineHelperVariable + "=on"}
	if _, err := world.process.Capabilities(t.Context()); err == nil || inferLocalNoneOf(err) != InferLocalNoneUnread {
		t.Errorf("a helper that does not answer: %v", err)
	}
	if _, err := world.process.Capabilities(t.Context()); err != nil {
		t.Errorf("the next look: %v", err)
	}
}

// Of many callers that hear of one look which got no answer, one alone starts the next: each look is a program of its own,
// and closing the engine ends the last of them only.
func TestEngineProcessLooksAgainOnce(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	world.process.settings.EngineCheckTimeout = time.Millisecond
	world.process.helperEnv = []string{testInferEngineHelperVariable + "=silent"}
	world.process.Check()
	<-world.process.checked
	world.process.settings.EngineCheckTimeout = testInferWait
	world.process.settings.EngineCheckWaitTimeout = 0
	begin, group := make(chan struct{}), sync.WaitGroup{}
	for range 32 {
		group.Go(func() {
			<-begin
			if err := world.process.checkAnswer(t.Context()); err == nil {
				t.Error("a look without an answer counts as one")
			}
		})
	}
	close(begin)
	group.Wait()
	if trials := world.process.trials(); trials != 2 {
		t.Fatalf("%d looks, not the first and one more", trials)
	}
}

// The helper is tried before this device's models are offered, once a version: a trial that went well is noted and the
// next process makes none, one that failed is made again, and another version's note counts for nothing.
func TestEngineProcessIsTriedOnceAVersion(t *testing.T) {
	note := filepath.Join(t.TempDir(), "engine-tried")
	// two lists, one after the other
	try := func(helper string) (uint64, error) {
		world := newTestInferEngineProcessWorld(t, true)
		world.process.settings.EngineCheckTimeout = testInferWait
		world.process.helperEnv = []string{testInferEngineHelperVariable + "=" + helper}
		world.process.triedPath = note
		world.process.TryOnce(t.Context())
		world.process.TryOnce(t.Context())
		_, err := world.process.Capabilities(t.Context())
		return world.process.trials(), err
	}
	if trials, err := try("refuse"); trials != 1 || inferLocalNoneOf(err) != InferLocalNoneSystem {
		t.Errorf("a helper that ends at its start: %d trials, %v", trials, err)
	}
	if trials, err := try("on"); trials != 1 || err != nil {
		t.Errorf("after one that failed: %d trials, %v", trials, err)
	}
	if trials, err := try("on"); trials != 0 || err != nil {
		t.Errorf("after one that went well: %d trials, %v", trials, err)
	}
	if err := os.WriteFile(note, []byte("another version\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint64{1, 0} {
		if trials, err := try("on"); trials != want || err != nil {
			t.Errorf("after another version's: %d trials, not %d, %v", trials, want, err)
		}
	}
}

// Reading the catalog, as a call to a remote model does, starts no trial; a list that offers downloads does, and the view
// that was kept before it is judged again.
func TestRouterJudgesTheLocalViewAgainAfterATrial(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, false)
	world.process.settings.EngineCheckTimeout = testInferWait
	world.process.helperEnv = []string{testInferEngineHelperVariable + "=refuse"}
	router, err := newInferRouter(&inferRouterArgs{Settings: DefaultInferSettings(), Manifest: world.manifest, Checker: &testInferPassChecker{}})
	if err != nil {
		t.Fatal(err)
	}
	router.setLocalEngine(world.process)
	for range 2 {
		catalog, err := router.Catalog(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if len(catalog.Entries()) == 0 || catalog.LocalNone() != "" || world.process.trials() != 0 {
			t.Errorf("before a trial: %d entries, %q, %d trials", len(catalog.Entries()), catalog.LocalNone(), world.process.trials())
		}
	}
	router.tryLocalEngine(t.Context())
	catalog, err := router.Catalog(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog.Entries()) != 0 || catalog.LocalNone() != InferLocalNoneSystem {
		t.Errorf("after it: %d entries, %q", len(catalog.Entries()), catalog.LocalNone())
	}
}

// The app closes while a model loads: the helper ends, and the call that waits for it answers.
func TestEngineProcessCloseEndsAHelperThatLoads(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	world.process.helperEnv = []string{testInferEngineHelperVariable + "=silent"}
	loading, answered := make(chan struct{}), make(chan error, 1)
	call := world.callWith("hello")
	call.Request.loading = func() { close(loading) }
	go func() {
		answered <- world.process.Generate(context.Background(), call, (&testInferEmitted{}).emit)
	}()
	<-loading
	world.process.Close()
	select {
	case err := <-answered:
		if err == nil {
			t.Error("a call on a helper that never loaded its model answered")
		}
	case <-time.After(testInferWait):
		t.Fatal("the call still waits after Close")
	}
}

// Real time, but that a wait of timeout runs only when the test says.
type testInferIdleClock struct {
	RealClock
	timeout time.Duration

	stateLock sync.Mutex
	functions []func()
}

func (self *testInferIdleClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	if timeout != self.timeout {
		return self.RealClock.AfterFunc(timeout, function)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.functions = append(self.functions, function)
	return func() bool { return false }
}

// A loaded model's helper ends once no call has come to it for EngineIdleTimeout, giving its memory back, and not where
// one has come since. The next call loads the model again.
func TestEngineProcessEndsAnIdleHelper(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	// another than the load's bound, so that the clock tells the two apart
	world.process.settings.EngineIdleTimeout = world.process.settings.EngineLoadTimeout + time.Minute
	clock := &testInferIdleClock{timeout: world.process.settings.EngineIdleTimeout}
	world.process.clock = clock
	loadCount := 0
	say := func(text string) *inferEngineModelProcess {
		emitted := &testInferEmitted{}
		call := world.callWith(text)
		call.Request.loading = func() { loadCount += 1 }
		if err := world.process.Generate(t.Context(), call, emitted.emit); err != nil {
			t.Fatal(err)
		}
		if testInferText(emitted.all()) != "echo: "+text {
			t.Errorf("answered %q", testInferText(emitted.all()))
		}
		for _, model := range world.process.models {
			return model
		}
		t.Fatal("no helper runs the model")
		return nil
	}
	first := say("hello")
	if again := say("again"); again != first {
		t.Fatal("the second call loaded the model anew")
	}
	if len(clock.functions) != 2 || loadCount != 1 {
		t.Fatalf("%d waits and %d loads told after two calls", len(clock.functions), loadCount)
	}
	clock.functions[0]()
	if first.helper.ended() {
		t.Error("a helper that a call has come to since was ended")
	}
	clock.functions[1]()
	if !first.helper.ended() || len(world.process.models) != 0 {
		t.Error("an idle helper kept its memory")
	}
	if after := say("after"); after == first || loadCount != 2 {
		t.Errorf("the next call runs on the helper that ended, or was not told of the load: %d loads told", loadCount)
	}
}

// A call canceled while its model loads returns at once; the load goes on, and the next call runs on it.
func TestEngineProcessCanceledWhileItsModelLoads(t *testing.T) {
	world := newTestInferEngineProcessWorld(t, true)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	call := world.callWith("hello")
	call.Request.loading = cancel
	var inferErr *InferError
	if err := world.process.Generate(ctx, call, (&testInferEmitted{}).emit); !errors.As(err, &inferErr) || inferErr.Code != InferErrorCanceled {
		t.Fatalf("a call canceled while its model loads: %v", err)
	}
	emitted := &testInferEmitted{}
	if err := world.process.Generate(t.Context(), world.callWith("again"), emitted.emit); err != nil || testInferText(emitted.all()) != "echo: again" {
		t.Errorf("the next call: %v, %q", err, testInferText(emitted.all()))
	}
	if len(world.process.models) != 1 {
		t.Errorf("%d helpers for one model", len(world.process.models))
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
		confinement := []string{inferEngineEnvLibraryPaths, inferEngineEnvEngineDirectory, inferEngineEnvModelDirectory, inferEngineEnvDeniedDirectory}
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

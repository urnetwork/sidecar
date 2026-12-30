//go:build !ios_extension && !sidecar_http && !js

package sidecar

// ur.io's local engine over messages to Workers (infer_host_worker.go; INFER-M13-02), with stand-ins for the Workers: a
// call through the router reaching the engine Worker with the model's file and the load settings; a cancel naming its
// generation; a Worker lost, silent or let go; and the browser's storage as a pull's, with its progress, its errors, and
// a model that the browser deleted. What the engine's own Worker does is not tested here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// A stand-in for one Worker: serve answers each request on the goroutine that sent it, and Next gives the answers.
type testInferWorker struct {
	kind    InferWorkerKind
	serve   func(worker *testInferWorker, request *inferWorkerRequest)
	changed chan struct{}

	stateLock sync.Mutex
	requests  []*inferWorkerRequest
	messages  [][]byte
	gone      string
}

// See InferWorkerPort. A Worker that is gone hears nothing.
func (self *testInferWorker) Send(message []byte) {
	request := &inferWorkerRequest{}
	if err := json.Unmarshal(message, request); err != nil {
		panic(err)
	}
	heard := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.gone != "" {
			return false
		}
		self.requests = append(self.requests, request)
		return true
	}()
	if heard {
		self.serve(self, request)
	}
}

// See InferWorkerPort.
func (self *testInferWorker) Next() ([]byte, string) {
	for {
		message, gone := func() ([]byte, string) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if len(self.messages) == 0 {
				return nil, self.gone
			}
			message := self.messages[0]
			self.messages = self.messages[1:]
			return message, ""
		}()
		if message != nil || gone != "" {
			return message, gone
		}
		<-self.changed
	}
}

// See InferWorkerPort.
func (self *testInferWorker) Close() {
	self.end("closed")
}

// Ends the Worker for gone, where it has not ended.
func (self *testInferWorker) end(gone string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.gone == "" {
		self.gone = gone
		self.signalWithLock()
	}
}

// Sends each message to the host.
func (self *testInferWorker) answer(messages ...string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.gone != "" {
		return
	}
	for _, message := range messages {
		self.messages = append(self.messages, []byte(message))
	}
	self.signalWithLock()
}

func (self *testInferWorker) signalWithLock() {
	select {
	case self.changed <- struct{}{}:
	default:
	}
}

// Why the Worker is gone, empty while it runs.
func (self *testInferWorker) ended() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.gone
}

// The ops the Worker heard, a generation's and a cancel's with their number.
func (self *testInferWorker) ops() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ops := []string{}
	for _, request := range self.requests {
		op := request.Op
		if request.Generation != 0 {
			op = fmt.Sprintf("%s %d", op, request.Generation)
		}
		ops = append(ops, op)
	}
	return ops
}

// Every Worker a host started, each serving its look and its load, and ops for the rest.
type testInferWorkers struct {
	capabilities string
	// the storage's JSON, as a look answers it
	storage string
	// what an op other than look and load does, by its name; nil for a generation's answers "hello", usage and end
	ops map[string]func(worker *testInferWorker, request *inferWorkerRequest)

	stateLock sync.Mutex
	workers   []*testInferWorker
}

// Workers of a browser on device whose storage holds whole each of sha256s.
func newTestInferWorkers(device *InferDeviceCapabilities, sha256s ...string) *testInferWorkers {
	encoded, _ := json.Marshal(&inferHostCapabilities{InferDeviceCapabilities: *device.clone()})
	return &testInferWorkers{
		capabilities: string(encoded),
		storage:      testInferWorkerStorage(1024*1024*1024*1024, InferPullFileWhole, sha256s...),
		ops:          map[string]func(worker *testInferWorker, request *inferWorkerRequest){},
	}
}

// A storage with freeByteCount free and each of sha256s in state.
func testInferWorkerStorage(freeByteCount int64, state InferPullFileState, sha256s ...string) string {
	storage := &inferWorkerStorage{FreeByteCount: &freeByteCount, Files: []*inferWorkerFile{}}
	for _, sha256 := range sha256s {
		storage.Files = append(storage.Files, &inferWorkerFile{Sha256: sha256, State: state})
	}
	encoded, _ := json.Marshal(storage)
	return string(encoded)
}

// Starts a stand-in, as InferWorkerHostArgs.Open.
func (self *testInferWorkers) open(kind InferWorkerKind) InferWorkerPort {
	worker := &testInferWorker{kind: kind, serve: self.serve, changed: make(chan struct{}, 1)}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.workers = append(self.workers, worker)
	return worker
}

func (self *testInferWorkers) serve(worker *testInferWorker, request *inferWorkerRequest) {
	if op := self.ops[request.Op]; op != nil {
		op(worker, request)
		return
	}
	switch request.Op {
	case "look":
		worker.answer(fmt.Sprintf(`{"end":{"capabilities":%s},"storage":%s}`, self.capabilities, self.storage))
	case "load":
		// a message that says only that the Worker is at work
		worker.answer(`{}`, `{"end":{}}`)
	case "generate":
		worker.answer(
			`{"event":{"kind":"text","text":"hello"}}`,
			`{"event":{"kind":"usage","usage":{"input_tokens":3,"output_tokens":1,"cached_tokens":0,"reasoning_tokens":0}}}`,
			`{"end":{}}`)
	}
}

// The Workers of kind started so far, in order.
func (self *testInferWorkers) of(kind InferWorkerKind) []*testInferWorker {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.DeleteFunc(slices.Clone(self.workers), func(worker *testInferWorker) bool {
		return worker.kind != kind
	})
}

// The host over workers, on clock, nil for real time.
func newTestInferWorkerHost(t *testing.T, workers *testInferWorkers, clock Clock) *InferWorkerHost {
	t.Helper()
	host, err := NewInferWorkerHost(t.Context(), &InferWorkerHostArgs{Open: workers.open, ApiUrl: "https://api.example", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return host
}

// A browser's device. A phone's platform stands for the browser's until the manifest names one of its own.
func testInferWorkerDevice() *InferDeviceCapabilities {
	return testInferDevice("android/arm64", InferDeviceClassPhone, 8, false, InferAcceleratorGpu)
}

// The model file that testInferWorkerDevice loads for the E2B.
func testInferWorkerFile() *InferManifestModelFile {
	return testInferManifest().Model("gemma-4-e2b").Files[1]
}

// A router whose local engine is host's, over host's own model files.
func newTestInferWorkerRouter(t *testing.T, host *InferWorkerHost) *inferRouter {
	t.Helper()
	settings := DefaultInferSettings()
	router, err := newInferRouter(&inferRouterArgs{Settings: settings, Manifest: testInferManifest(), Checker: &testInferPassChecker{}})
	if err != nil {
		t.Fatal(err)
	}
	engine := newInferHostEngine(&inferHostEngineArgs{Host: host, Models: host, Settings: settings})
	router.setLocalEngine(engine)
	t.Cleanup(engine.close)
	return router
}

// A listener that keeps each event, and says when the last has come.
type testInferWorkerListener struct {
	stateLock sync.Mutex
	events    []*InferEvent
	last      chan *InferEvent
}

func newTestInferWorkerListener() *testInferWorkerListener {
	return &testInferWorkerListener{last: make(chan *InferEvent, 1)}
}

// See SidecarLocalInferenceListener.
func (self *testInferWorkerListener) OnEvent(eventJson string) {
	event := &InferEvent{}
	if err := json.Unmarshal([]byte(eventJson), event); err != nil {
		panic(err)
	}
	self.stateLock.Lock()
	self.events = append(self.events, event)
	self.stateLock.Unlock()
	if event.Kind == InferEventEnd || event.Kind == InferEventError {
		self.last <- event
	}
}

// The generation's last event.
func (self *testInferWorkerListener) wait(t *testing.T) *InferEvent {
	t.Helper()
	select {
	case event := <-self.last:
		return event
	case <-time.After(testInferWait):
		t.Fatal("the generation did not end")
		return nil
	}
}

// A clock that says when a timer was armed on it.
type testInferWorkerClock struct {
	*testInferDownloadClock
	armed chan time.Duration
}

// See Clock.
func (self *testInferWorkerClock) AfterFunc(timeout time.Duration, function func()) (stop func() bool) {
	stop = self.testInferDownloadClock.AfterFunc(timeout, function)
	self.armed <- timeout
	return stop
}

// Two calls through the router run in one engine Worker: loaded once, by the file's SHA-256 and with the load settings a
// host takes, each generation with the call's request, its events in order. The files Worker that looked has ended.
func TestWorkerHostRoundTrip(t *testing.T) {
	file := testInferWorkerFile()
	workers := newTestInferWorkers(testInferWorkerDevice(), file.Sha256)
	router := newTestInferWorkerRouter(t, newTestInferWorkerHost(t, workers, nil))
	for range 2 {
		events, err := router.Infer(t.Context(), testInferRequest("local-gemma-4-e2b-off", ""))
		if err != nil {
			t.Fatal(err)
		}
		all := testInferDrain(t, events)
		if kinds := testInferKinds(all); !slices.Equal(kinds, []InferEventKind{InferEventStart, InferEventText, InferEventUsage, InferEventEnd}) {
			t.Fatalf("events %v", kinds)
		}
		if testInferText(all) != "hello" {
			t.Errorf("text %q", testInferText(all))
		}
	}
	engines := workers.of(InferWorkerKindEngine)
	if len(engines) != 1 {
		t.Fatalf("%d engine Workers", len(engines))
	}
	if ops := engines[0].ops(); !slices.Equal(ops, []string{"load", "generate 1", "generate 2"}) {
		t.Fatalf("ops %v", ops)
	}
	settings := &inferHostLoadSettings{}
	if err := json.Unmarshal(engines[0].requests[0].Settings, settings); err != nil {
		t.Fatal(err)
	}
	if engines[0].requests[0].File.Sha256 != file.Sha256 || settings.Backend != "gpu" || settings.MaxTokenCount != 32*1024 {
		t.Errorf("load %+v, settings %+v", engines[0].requests[0].File, settings)
	}
	request := &inferHostRequest{}
	if err := json.Unmarshal(engines[0].requests[1].Request, request); err != nil {
		t.Fatal(err)
	}
	if len(request.Messages) != 1 || request.Messages[0].Text() != "hello" || request.Conversation == "" {
		t.Errorf("request %+v", request)
	}
	files := workers.of(InferWorkerKindFiles)
	if len(files) != 1 || files[0].ended() == "" {
		t.Errorf("%d files Workers, or the look's still runs", len(files))
	}
}

// A Worker lost between two calls fails the next one engine_failed, which the Harness asks again, and the call after it
// runs in a new Worker with the model loaded again.
func TestWorkerHostLoadsAgainAfterALostWorker(t *testing.T) {
	workers := newTestInferWorkers(testInferWorkerDevice(), testInferWorkerFile().Sha256)
	router := newTestInferWorkerRouter(t, newTestInferWorkerHost(t, workers, nil))
	if last := testInferHostCall(t, router, "local-gemma-4-e2b-off"); last.Kind != InferEventEnd {
		t.Fatalf("the first call ended %+v", last)
	}
	workers.of(InferWorkerKindEngine)[0].end("lost")
	if last := testInferHostCall(t, router, "local-gemma-4-e2b-off"); last.Kind != InferEventError || last.Error.Code != InferErrorEngineFailed {
		t.Fatalf("a lost Worker's call ended %+v", last)
	}
	if last := testInferHostCall(t, router, "local-gemma-4-e2b-off"); last.Kind != InferEventEnd {
		t.Fatalf("the call after it ended %+v", last)
	}
	engines := workers.of(InferWorkerKindEngine)
	if len(engines) != 2 {
		t.Fatalf("%d engine Workers", len(engines))
	}
	if ops := engines[1].ops(); !slices.Equal(ops, []string{"load", "generate 1"}) {
		t.Errorf("the new Worker heard %v", ops)
	}
}

// Loads testInferWorkerFile on host.
func testInferWorkerLoad(t *testing.T, host *InferWorkerHost) int64 {
	t.Helper()
	handle, err := host.Load(testInferWorkerFile().Sha256, `{"backend":"gpu","max_token_count":32768}`)
	if err != nil {
		t.Fatal(err)
	}
	return handle
}

// A cancel names the generation that runs, whose Worker stays for the next one. With none running it says nothing.
func TestWorkerHostCancelNamesItsGeneration(t *testing.T) {
	workers := newTestInferWorkers(testInferWorkerDevice(), testInferWorkerFile().Sha256)
	generating := make(chan struct{}, 2)
	workers.ops["generate"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		generating <- struct{}{}
	}
	workers.ops["cancel"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(`{"error":{"code":"canceled","message":"the call was stopped"}}`)
	}
	host := newTestInferWorkerHost(t, workers, nil)
	handle := testInferWorkerLoad(t, host)
	host.Cancel(handle)
	for range 2 {
		listener := newTestInferWorkerListener()
		go host.Generate(handle, `{}`, listener)
		<-generating
		host.Cancel(handle)
		if last := listener.wait(t); last.Kind != InferEventError || last.Error.Code != InferErrorCanceled {
			t.Fatalf("a canceled generation ended %+v", last)
		}
	}
	engines := workers.of(InferWorkerKindEngine)
	if len(engines) != 1 || engines[0].ended() != "" {
		t.Fatalf("%d engine Workers, or the one is gone", len(engines))
	}
	if ops := engines[0].ops(); !slices.Equal(ops, []string{"load", "generate 1", "cancel 1", "generate 2", "cancel 2"}) {
		t.Errorf("ops %v", ops)
	}
}

// A Worker that says nothing for HostWorkerSilenceTimeout while it generates is ended, and its call is engine_failed.
// Each message starts the time over.
func TestWorkerHostEndsASilentWorker(t *testing.T) {
	workers := newTestInferWorkers(testInferWorkerDevice(), testInferWorkerFile().Sha256)
	workers.ops["generate"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(`{"event":{"kind":"text","text":"hello"}}`)
	}
	clock := &testInferWorkerClock{testInferDownloadClock: newTestInferDownloadClock(), armed: make(chan time.Duration, 64)}
	host := newTestInferWorkerHost(t, workers, clock)
	handle := testInferWorkerLoad(t, host)
	listener := newTestInferWorkerListener()
	go host.Generate(handle, `{}`, listener)
	silence := DefaultInferSettings().HostWorkerSilenceTimeout
	// armed for the text, and again after it
	for armed := 0; armed < 2; {
		if <-clock.armed == silence {
			armed += 1
		}
	}
	if fired := clock.fire(silence); fired != 1 {
		t.Errorf("%d timers were left", fired)
	}
	if last := listener.wait(t); last.Kind != InferEventError || last.Error.Code != InferErrorEngineFailed {
		t.Fatalf("a silent Worker's call ended %+v", last)
	}
	if workers.of(InferWorkerKindEngine)[0].ended() == "" {
		t.Error("the silent Worker still runs")
	}
}

// An unload ends the model's Worker, its generation with it, and the handle is no model's any more.
func TestWorkerHostUnloadEndsTheWorker(t *testing.T) {
	workers := newTestInferWorkers(testInferWorkerDevice(), testInferWorkerFile().Sha256)
	generating := make(chan struct{}, 1)
	workers.ops["generate"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		generating <- struct{}{}
	}
	host := newTestInferWorkerHost(t, workers, nil)
	handle := testInferWorkerLoad(t, host)
	listener := newTestInferWorkerListener()
	go host.Generate(handle, `{}`, listener)
	<-generating
	host.Unload(handle)
	if last := listener.wait(t); last.Kind != InferEventError || last.Error.Code != InferErrorEngineFailed {
		t.Fatalf("a generation under an unload ended %+v", last)
	}
	if workers.of(InferWorkerKindEngine)[0].ended() == "" {
		t.Error("the Worker still runs")
	}
	testInferErrorOf(t, host.Generate(handle, `{}`, newTestInferWorkerListener()), InferErrorEngineFailed)
	if started := len(workers.of(InferWorkerKindEngine)); started != 1 {
		t.Errorf("%d engine Workers", started)
	}
}

// The codes a call keeps, and engine_failed for any other. A Worker whose engine failed is not used again; one that
// refused a call is.
func TestWorkerHostGenerationErrors(t *testing.T) {
	cases := []struct {
		code  string
		want  InferErrorCode
		stays bool
	}{
		{code: "canceled", want: InferErrorCanceled, stays: true},
		{code: "context_length", want: InferErrorContextLength, stays: true},
		{code: "model_refused", want: InferErrorModelRefused, stays: true},
		{code: "engine_failed", want: InferErrorEngineFailed},
		{code: "insufficient_quota", want: InferErrorEngineFailed},
		{code: "", want: InferErrorEngineFailed},
	}
	for _, c := range cases {
		workers := newTestInferWorkers(testInferWorkerDevice(), testInferWorkerFile().Sha256)
		workers.ops["generate"] = func(worker *testInferWorker, request *inferWorkerRequest) {
			worker.answer(fmt.Sprintf(`{"error":{"code":%q,"message":"why"}}`, c.code))
		}
		host := newTestInferWorkerHost(t, workers, nil)
		listener := newTestInferWorkerListener()
		if err := host.Generate(testInferWorkerLoad(t, host), `{}`, listener); err != nil {
			t.Fatal(err)
		}
		if last := listener.wait(t); last.Kind != InferEventError || last.Error.Code != c.want || last.Error.Message != "why" {
			t.Errorf("%q ended %+v", c.code, last)
		}
		if stays := workers.of(InferWorkerKindEngine)[0].ended() == ""; stays != c.stays {
			t.Errorf("after %q the Worker stays %t", c.code, stays)
		}
	}
}

// A browser that can run no model gives no host, only the Worker's word for what it lacks.
func TestWorkerHostUnfitBrowser(t *testing.T) {
	workers := newTestInferWorkers(testInferWorkerDevice())
	workers.ops["look"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(`{"error":{"code":"model_refused","message":"this browser has no WebGPU","reason":"no_webgpu"}}`)
	}
	_, err := NewInferWorkerHost(t.Context(), &InferWorkerHostArgs{Open: workers.open, ApiUrl: "https://api.example"})
	if refused := testInferErrorOf(t, err, InferErrorModelRefused); refused.Reason != "no_webgpu" {
		t.Errorf("the reason is %q", refused.Reason)
	}
}

// A load that finds no whole file, since the browser deleted it, is model_refused, and the file then reads absent.
func TestWorkerHostModelTheBrowserDeleted(t *testing.T) {
	file := testInferWorkerFile()
	workers := newTestInferWorkers(testInferWorkerDevice(), file.Sha256)
	workers.ops["load"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(`{"error":{"code":"model_not_whole","message":"no such file"},"storage":{"files":[]}}`)
	}
	host := newTestInferWorkerHost(t, workers, nil)
	if path, err := host.WholePath(t.Context(), file); err != nil || path != file.Sha256 {
		t.Fatalf("a whole file's path is %q, %v", path, err)
	}
	_, err := host.Load(file.Sha256, `{}`)
	testInferErrorOf(t, err, InferErrorModelRefused)
	if state := host.fileState(file); state != InferPullFileAbsent {
		t.Errorf("the deleted file reads %s", state)
	}
	if _, err := host.WholePath(t.Context(), file); !errors.Is(err, ErrInferModelNotWhole) {
		t.Errorf("the deleted file's path: %v", err)
	}
	if workers.of(InferWorkerKindEngine)[0].ended() == "" {
		t.Error("the Worker without a model still runs")
	}
}

// A fetch gives the Worker the file's pins, the api's url and the settings' bounds, and reports its progress; the file
// reads part while it runs and whole once the Worker says so.
func TestWorkerHostFetch(t *testing.T) {
	file := testInferWorkerFile()
	workers := newTestInferWorkers(testInferWorkerDevice())
	workers.ops["fetch"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(
			`{"event":{"chunk_count":2,"done_chunk_count":0,"done_byte_count":0}}`,
			`{"event":{"chunk_count":2,"done_chunk_count":1,"done_byte_count":1024}}`,
			fmt.Sprintf(`{"end":{},"storage":%s}`, testInferWorkerStorage(1, InferPullFileWhole, file.Sha256)))
	}
	host := newTestInferWorkerHost(t, workers, nil)
	if state := host.fileState(file); state != InferPullFileAbsent || !host.hasRoom(file) {
		t.Fatalf("before the fetch the file reads %s, or has no room", state)
	}
	doneByteCounts := []int64{}
	states := []InferPullFileState{}
	if err := host.fetch(t.Context(), file, func(progress *InferModelDownloadProgress) {
		doneByteCounts = append(doneByteCounts, progress.DoneByteCount)
		states = append(states, host.fileState(file))
		if progress.Sha256 != file.Sha256 || progress.ByteCount != file.ByteCount || progress.ChunkCount != 2 {
			t.Errorf("progress %+v", progress)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(doneByteCounts, []int64{0, 1024}) || !slices.Equal(states, []InferPullFileState{InferPullFilePart, InferPullFilePart}) {
		t.Errorf("progress %v, states %v", doneByteCounts, states)
	}
	if state := host.fileState(file); state != InferPullFileWhole {
		t.Errorf("a fetched file reads %s", state)
	}
	files := workers.of(InferWorkerKindFiles)
	if len(files) != 2 || files[1].ended() == "" {
		t.Fatalf("%d files Workers, or the fetch's still runs", len(files))
	}
	request := files[1].requests[0]
	settings := &inferWorkerFetchSettings{}
	if err := json.Unmarshal(request.Settings, settings); err != nil {
		t.Fatal(err)
	}
	if request.File.Sha256 != file.Sha256 || request.File.IndexSha256 != file.IndexSha256 || request.File.ByteCount != file.ByteCount || request.ApiUrl != "https://api.example" {
		t.Errorf("the fetch asked %+v at %s", request.File, request.ApiUrl)
	}
	if settings.ChunkFetchConcurrency != 4 || settings.ChunkTimeoutMs != 5*60*1000 || settings.FreeSpaceMarginFraction != 0.1 {
		t.Errorf("the fetch's settings %+v", settings)
	}
}

// A fetch whose context ends is stopped with its Worker, and what it had done stays counted. Room is asked for what is
// left alone.
func TestWorkerHostFetchStopsWithItsContext(t *testing.T) {
	file := testInferWorkerFile()
	margin := inferDownloadNeedByteCount(0, file.ByteCount, DefaultInferSettings())
	workers := newTestInferWorkers(testInferWorkerDevice())
	workers.storage = testInferWorkerStorage(margin, InferPullFileWhole)
	workers.ops["fetch"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(fmt.Sprintf(`{"event":{"chunk_count":2,"done_chunk_count":2,"done_byte_count":%d}}`, file.ByteCount))
	}
	host := newTestInferWorkerHost(t, workers, nil)
	if host.hasRoom(file) {
		t.Error("a file has room in the margin alone")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if err := host.fetch(ctx, file, func(progress *InferModelDownloadProgress) { cancel() }); !errors.Is(err, context.Canceled) {
		t.Fatalf("a stopped fetch ended %v", err)
	}
	if workers.of(InferWorkerKindFiles)[1].ended() == "" {
		t.Error("the stopped fetch's Worker still runs")
	}
	if state := host.fileState(file); state != InferPullFilePart || !host.hasRoom(file) {
		t.Errorf("a stopped fetch's file reads %s, or has no room for the rest", state)
	}
	if err := host.fetch(ctx, file, nil); !errors.Is(err, context.Canceled) || len(workers.of(InferWorkerKindFiles)) != 2 {
		t.Errorf("a fetch after its context ended: %v", err)
	}
}

// A fetch's errors are the download's own, the chunk with them; a Worker that is gone is download_unavailable.
func TestWorkerHostFetchErrors(t *testing.T) {
	file := testInferWorkerFile()
	cases := []struct {
		answer string
		code   InferDownloadErrorCode
		chunk  int
	}{
		{answer: `{"error":{"code":"download_corrupt","message":"why","chunk":3}}`, code: InferDownloadErrorCorrupt, chunk: 3},
		{answer: `{"error":{"code":"download_corrupt","message":"why"}}`, code: InferDownloadErrorCorrupt, chunk: -1},
		{answer: `{"error":{"code":"download_absent","message":"why"}}`, code: InferDownloadErrorAbsent, chunk: -1},
		{answer: `{"error":{"code":"download_unavailable","message":"why"}}`, code: InferDownloadErrorUnavailable, chunk: -1},
		{answer: `{"error":{"code":"download_no_space","message":"why"}}`, code: InferDownloadErrorNoSpace, chunk: -1},
		{answer: ``, code: InferDownloadErrorUnavailable, chunk: -1},
	}
	for _, c := range cases {
		workers := newTestInferWorkers(testInferWorkerDevice())
		workers.ops["fetch"] = func(worker *testInferWorker, request *inferWorkerRequest) {
			if c.answer == "" {
				worker.end("lost")
				return
			}
			worker.answer(c.answer)
		}
		err := newTestInferWorkerHost(t, workers, nil).fetch(t.Context(), file, nil)
		var downloadErr *InferDownloadError
		if !errors.As(err, &downloadErr) || downloadErr.Code != c.code || downloadErr.Chunk != c.chunk || downloadErr.Sha256 != file.Sha256 {
			t.Errorf("%s ended %v", c.answer, err)
		}
	}
}

// A Sidecar whose state is on no disk pulls nothing, until its host brings a store of its own: the pull then fetches and
// removes through it, and is gone again with the host.
func TestSidecarPullsIntoItsHostsStore(t *testing.T) {
	instance, enrollment := newTestEnrolledInstance(t)
	platform := newTestSidecarPlatform()
	sidecar, err := NewSidecar(context.Background(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil, testSidecarSettings(platform))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := sidecar.CloseAndWait(ctx); err != nil {
			t.Error(err)
		}
	})
	if _, err := sidecar.InferPull(); !errors.Is(err, ErrInferNoModelDirectory) {
		t.Fatalf("a pull with no disk and no host: %v", err)
	}
	workers := newTestInferWorkers(testInferWorkerDevice())
	workers.ops["fetch"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(fmt.Sprintf(`{"end":{},"storage":%s}`, testInferWorkerStorage(1, InferPullFileWhole, request.File.Sha256)))
	}
	workers.ops["remove"] = func(worker *testInferWorker, request *inferWorkerRequest) {
		worker.answer(`{"end":{},"storage":{"files":[]}}`)
	}
	if err := sidecar.SetLocalInferenceHost(newTestInferWorkerHost(t, workers, nil)); err != nil {
		t.Fatal(err)
	}
	pull, err := sidecar.InferPull()
	if err != nil {
		t.Fatal(err)
	}
	if err := pull.Pull(t.Context(), "local-gemma-4-e2b-off", nil); err != nil {
		t.Fatal(err)
	}
	if state, _, err := pull.State(t.Context(), "local-gemma-4-e2b-off"); err != nil || state != InferPullFileWhole {
		t.Errorf("a pulled model reads %s, %v", state, err)
	}
	if err := pull.Remove(t.Context(), "local-gemma-4-e2b-off"); err != nil {
		t.Fatal(err)
	}
	if state, _, err := pull.State(t.Context(), "local-gemma-4-e2b-off"); err != nil || state != InferPullFileAbsent {
		t.Errorf("a removed model reads %s, %v", state, err)
	}
	if err := sidecar.SetLocalInferenceHost(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sidecar.InferPull(); !errors.Is(err, ErrInferNoModelDirectory) {
		t.Errorf("a pull after its host went: %v", err)
	}
}

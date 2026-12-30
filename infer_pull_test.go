//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Pulling a local model (infer_pull.go; INFER-M11-06, CO-49): through INFER-M11-11's chunked download against local
// test servers for the api and the publisher (infer_download_test.go's world), resumed at the first chunk missing; the
// model's file and nothing else, on a computer too; progress by its chunks; a model the device cannot run never pulled; a
// removal leaving nothing; and a local call over the pulled model sending no request anywhere (IC-5).

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// A manifest of one local model, test-model, whose file is world's, and an engine for a Mac and for the phones.
func testInferPullManifest(world *testInferDownloadWorld) *InferManifest {
	model := testInferManifestModel("test-model", 1, 32*1024)
	model.Accelerators = []InferAccelerator{InferAcceleratorCpu}
	model.DecodeRates = nil
	model.Files = []*InferManifestModelFile{world.file}
	engines := []*InferManifestEngine{
		{Platform: "android/arm64", Version: "v0.19.1"},
		{Platform: "ios/arm64", Version: "v0.19.1"},
		{Platform: "darwin/arm64", Version: "v0.19.1", Libraries: []*InferManifestEngineFile{testInferManifestEngineFile("liblitert-lm.dylib", 1000)}},
	}
	return &InferManifest{Version: 1, Engines: engines, Models: []*InferManifestModel{model}}
}

// A pull of world's model for device, into a fresh directory.
func newTestInferPull(t *testing.T, world *testInferDownloadWorld, manifest *InferManifest, device *InferDeviceCapabilities) *InferPull {
	t.Helper()
	pull, err := NewInferPull(&InferPullArgs{
		ApiUrl:         "https://api.example",
		Transport:      world.transport,
		ModelDirectory: filepath.Join(t.TempDir(), "models"),
		Manifest:       manifest,
		Device: func(ctx context.Context) (*InferDeviceCapabilities, error) {
			return device.clone(), nil
		},
		Settings:      world.settings,
		Log:           NewNoopLogger(),
		FreeByteCount: func(directory string) (int64, error) { return 1024 * 1024 * 1024 * 1024, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return pull
}

// Progress heard, in order.
type testInferPullHeard struct {
	stateLock sync.Mutex
	progress  []*InferPullProgress
}

func (self *testInferPullHeard) listener(progress *InferPullProgress) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	copied := *progress
	self.progress = append(self.progress, &copied)
}

func (self *testInferPullHeard) all() []*InferPullProgress {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.progress)
}

// A pull takes the model through the chunked download; one stopped mid-file resumes at the first chunk not done,
// fetching none done again and the index not again, and the file opens whole only then.
func TestPullModelThroughChunkedDownload(t *testing.T) {
	world := newTestInferDownloadWorld(t, 4*4096+100, 4096)
	world.settings.ModelChunkFetchConcurrency = 1
	device := testInferDevice("android/arm64", InferDeviceClassPhone, 8, false)
	pull := newTestInferPull(t, world, testInferPullManifest(world), device)
	installs := 0
	pull.installed = func() { installs += 1 }
	// the connection is cut at chunk 2: its answer is held until the pull has given up on it
	ctx, cancel := context.WithCancel(context.Background())
	released := make(chan struct{})
	world.setGate(func(asked string) {
		if asked == "api chunk 2" {
			cancel()
			<-released
		}
	})
	err := pull.Pull(ctx, "local-test-model-off", nil)
	close(released)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a pull stopped mid-file answered %v", err)
	}
	if state := pull.FileState(world.file); state != InferPullFilePart {
		t.Errorf("a pull stopped mid-file left %s", state)
	}
	if _, err := pull.WholePath(context.Background(), world.file); !errors.Is(err, ErrInferModelNotWhole) {
		t.Errorf("a part opened: %v", err)
	}
	if installs != 0 {
		t.Error("a pull stopped mid-file told of an install")
	}
	world.setGate(nil)
	heard := &testInferPullHeard{}
	if err := pull.Pull(context.Background(), "local-test-model", heard.listener); err != nil {
		t.Fatal(err)
	}
	if installs != 1 {
		t.Errorf("the pull that left the file whole told of %d installs", installs)
	}
	counts := world.chunkCounts("api")
	for chunk := range 5 {
		want := 1
		if chunk == 2 {
			want = 2
		}
		if counts[chunk] != want {
			t.Errorf("chunk %d asked %d times, want %d (%v)", chunk, counts[chunk], want, counts)
		}
	}
	if world.countOf("api index") != 1 {
		t.Errorf("the index was asked %d times", world.countOf("api index"))
	}
	progress := heard.all()
	if len(progress) == 0 || progress[0].DoneChunkCount != 2 || progress[0].ChunkCount != 5 || progress[0].Name != "local-test-model-off" {
		t.Fatalf("the resumed pull began at %+v", progress)
	}
	path, err := pull.WholePath(context.Background(), world.file)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(data, world.content) || pull.FileState(world.file) != InferPullFileWhole {
		t.Errorf("the whole file differs (%v)", err)
	}
}

// A computer's pull takes the model and nothing else, since the engine came with ur: its progress is the model's chunks
// done, in order, and every request is one for the model.
func TestPullOnAComputerTakesTheModelAlone(t *testing.T) {
	world := newTestInferDownloadWorld(t, 3*4096+7, 4096)
	world.settings.ModelChunkFetchConcurrency = 1
	device := testInferDevice("darwin/arm64", InferDeviceClassDesktop, 32, true)
	pull := newTestInferPull(t, world, testInferPullManifest(world), device)
	heard := &testInferPullHeard{}
	if err := pull.Pull(t.Context(), "local-test-model-off", heard.listener); err != nil {
		t.Fatal(err)
	}
	doneChunkCounts := []int{}
	for i, p := range heard.all() {
		if p.Phase != InferPullPhaseModel || p.Name != "local-test-model-off" || p.Sha256 != world.file.Sha256 || p.Source != "api" ||
			p.FileIndex != 1 || p.FileCount != 1 || p.ChunkCount != 4 {
			t.Errorf("progress %d is %+v", i, p)
		}
		doneChunkCounts = append(doneChunkCounts, p.DoneChunkCount)
	}
	if !slices.Equal(doneChunkCounts, []int{0, 1, 2, 3, 4}) {
		t.Errorf("chunks done heard %v", doneChunkCounts)
	}
	// the index and the four chunks
	if count := world.requestCount(); count != 5 {
		t.Errorf("the pull sent %d requests, not the model's 5", count)
	}
}

// A model this device lacks the memory for is refused with the catalog's reason and nothing is asked; a name that is
// no local model's is refused too.
func TestPullRefusesAModelTheDeviceCannotRun(t *testing.T) {
	world := newTestInferDownloadWorld(t, 4096, 4096)
	small := testInferDevice("android/arm64", InferDeviceClassPhone, 0, false)
	small.MemoryByteCount = 512 * 1024 * 1024
	pull := newTestInferPull(t, world, testInferPullManifest(world), small)
	if err := pull.Pull(context.Background(), "local-test-model-off", nil); !errors.Is(err, ErrInferModelUnavailable) ||
		!strings.Contains(err.Error(), "memory") {
		t.Errorf("a model past this device's memory: %v", err)
	}
	if err := pull.Pull(context.Background(), "chutes-qwen3.8-27b-tee-high", nil); !errors.Is(err, ErrInferModelUnknown) {
		t.Errorf("a remote model was pulled: %v", err)
	}
	if world.requestCount() != 0 {
		t.Errorf("a refused pull asked %d times", world.requestCount())
	}
}

// Remove leaves nothing of the model: no whole file, part, list or kept index, so it reads absent and opens nowhere.
func TestPullRemoveDeletesEveryState(t *testing.T) {
	world := newTestInferDownloadWorld(t, 2*4096, 4096)
	device := testInferDevice("android/arm64", InferDeviceClassPhone, 8, false)
	pull := newTestInferPull(t, world, testInferPullManifest(world), device)
	if err := pull.Pull(context.Background(), "local-test-model-off", nil); err != nil {
		t.Fatal(err)
	}
	if err := pull.Remove(context.Background(), "local-test-model-off"); err != nil {
		t.Fatal(err)
	}
	if state := pull.FileState(world.file); state != InferPullFileAbsent {
		t.Errorf("a removed model reads %s", state)
	}
	if _, err := pull.WholePath(context.Background(), world.file); !errors.Is(err, ErrInferModelNotWhole) {
		t.Errorf("a removed model opened: %v", err)
	}
	entries, err := os.ReadDir(pull.download.directory)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("a removal left %v", entries)
	}
}

// A local call over a pulled model reaches the app's engine and sends no request to the api or anything
// else (IC-5): the servers see nothing while it runs.
func TestLocalInferenceMakesNoServerRequest(t *testing.T) {
	world := newTestInferDownloadWorld(t, 2*4096, 4096)
	device := testInferDevice("android/arm64", InferDeviceClassPhone, 8, false)
	manifest := testInferPullManifest(world)
	pull := newTestInferPull(t, world, manifest, device)
	if err := pull.Pull(context.Background(), "local-test-model-off", nil); err != nil {
		t.Fatal(err)
	}
	before := world.requestCount()
	host := newTestInferHost(device, "")
	router, err := newInferRouter(&inferRouterArgs{Settings: world.settings, Manifest: manifest, Checker: &testInferPassChecker{}})
	if err != nil {
		t.Fatal(err)
	}
	engine := newInferHostEngine(&inferHostEngineArgs{Host: host, Models: pull, Settings: world.settings})
	defer engine.close()
	router.setLocalEngine(engine)
	events, err := router.Infer(context.Background(), testInferRequest("local-test-model-off", ""))
	if err != nil {
		t.Fatal(err)
	}
	if all := testInferDrain(t, events); all[len(all)-1].Kind != InferEventEnd || testInferText(all) != "hello" {
		t.Fatalf("the local call ended %+v", all[len(all)-1])
	}
	if after := world.requestCount(); after != before {
		t.Errorf("a local call sent %d requests", after-before)
	}
	loads, _, _, _ := host.taken()
	if len(loads) != 1 || filepath.Base(loads[0].path) != world.file.Sha256+".litertlm" {
		t.Errorf("the host loaded %+v, not the whole file", loads)
	}
}

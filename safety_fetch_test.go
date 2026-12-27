//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The classifier's files on a device (safety_fetch.go; SAFE-M13-05): taken from a local TLS api into the
// models' and the engine's safety directories, resumed after a cut, refusing a corrupted file, Ready only once every
// file is verified, the switch off and a file off its pin each answering unavailable, and a device that runs no
// classifier fetching nothing.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The api as a device takes a release's files from it: each file's index and chunks by its SHA-256, and the faults a test
// sets. What it served is kept by the file's name.
type testSafetyReleaseHost struct {
	server *httptest.Server
	// the download's, with chunks small enough that a test's file has several
	inferSettings *InferSettings

	stateLock sync.Mutex
	files     map[string]*testSafetyReleaseFile
	// a name's chunk that is refused once
	refuseOnce map[string]int
	// a name's chunks carry one byte changed
	corrupt map[string]bool
	// where set, no request is answered before it closes
	hold chan struct{}
	// each request: the name and "index" or the chunk's number
	requests []string
}

// One file the host serves.
type testSafetyReleaseFile struct {
	name    string
	content []byte
	index   *InferModelIndex
}

// A host, closed at the test's end.
func newTestSafetyReleaseHost(t *testing.T) *testSafetyReleaseHost {
	t.Helper()
	settings := DefaultInferSettings()
	settings.ModelChunkMinByteCount = 1
	settings.ModelChunkByteCount = 4096
	settings.ModelFetchRetryInterval = 0
	settings.ModelChunkFetchConcurrency = 1
	host := &testSafetyReleaseHost{inferSettings: settings, files: map[string]*testSafetyReleaseFile{}, refuseOnce: map[string]int{}, corrupt: map[string]bool{}}
	host.server = httptest.NewTLSServer(http.HandlerFunc(host.serve))
	t.Cleanup(host.server.Close)
	return host
}

// Serves one file's index or one of its chunks.
func (self *testSafetyReleaseHost) serve(writer http.ResponseWriter, request *http.Request) {
	parts := strings.Split(strings.TrimPrefix(request.URL.Path, "/compute/models/"), "/")
	hold := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.hold
	}()
	if hold != nil {
		<-hold
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	file := self.files[parts[0]]
	if file == nil || len(parts) < 2 {
		http.NotFound(writer, request)
		return
	}
	if parts[1] == "index" {
		self.requests = append(self.requests, file.name+" index")
		writer.Write(file.index.Bytes())
		return
	}
	n, err := strconv.Atoi(parts[len(parts)-1])
	_, ok := file.index.Chunk(n)
	if parts[1] != "chunks" || err != nil || !ok {
		http.NotFound(writer, request)
		return
	}
	self.requests = append(self.requests, file.name+" "+strconv.Itoa(n))
	if refused, ok := self.refuseOnce[file.name]; ok && refused == n {
		delete(self.refuseOnce, file.name)
		http.Error(writer, "refused", http.StatusForbidden)
		return
	}
	start := int64(n) * self.inferSettings.ModelChunkByteCount
	body := bytes.Clone(file.content[start:min(start+self.inferSettings.ModelChunkByteCount, int64(len(file.content)))])
	if self.corrupt[file.name] {
		body[len(body)/2] ^= 0xff
	}
	writer.Header().Set("Content-Length", strconv.Itoa(len(body)))
	writer.Write(body)
}

// The requests so far, and forgets them.
func (self *testSafetyReleaseHost) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	requests := self.requests
	self.requests = nil
	return requests
}

// Sets a fault under the lock.
func (self *testSafetyReleaseHost) set(fault func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	fault()
}

// The pin of content served as name.
func (self *testSafetyReleaseHost) pin(t *testing.T, name string, content []byte) *SafetyManifestFile {
	t.Helper()
	index, err := InferModelIndexBuild(bytes.NewReader(content), self.inferSettings.ModelChunkByteCount, self.inferSettings)
	if err != nil {
		t.Fatal(err)
	}
	self.set(func() {
		self.files[index.FileSha256()] = &testSafetyReleaseFile{name: name, content: content, index: index}
	})
	return &SafetyManifestFile{Name: name, Url: "https://publisher.example/files/" + name, ByteCount: int64(len(content)), Sha256: index.FileSha256(),
		IndexSha256: index.IndexSha256()}
}

// The platform this test runs on, where it is a desktop that runs the ur-engine helper.
func testSafetyDesktopPlatform(t *testing.T) string {
	t.Helper()
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if !slices.Contains(inferDesktopPlatforms, platform) {
		t.Skipf("no classifier runtime runs on %s", platform)
	}
	return platform
}

// A manifest on host pinning the synthetic vocabulary and table, a model for each class, and a runtime for platform,
// its models' switches auto, read through the strict parse.
func testSafetyStoreManifest(t *testing.T, host *testSafetyReleaseHost, platform string, auto bool) *SafetyManifest {
	t.Helper()
	confusables, err := os.ReadFile(filepath.Join("testdata", "safety", "normalize", "confusables.txt"))
	if err != nil {
		t.Fatal(err)
	}
	vocabulary := host.pin(t, "prompt-guard.spm.model", testSafetyModelWithCharsmap(t).proto())
	manifest := &SafetyManifest{
		Version:     1,
		Release:     "2026.11.27-test",
		Confusables: host.pin(t, "confusables.txt", confusables),
		Runtimes: []*SafetyManifestRuntime{{Platform: platform, Version: "1.22.0", ApiVersion: 22,
			Library: host.pin(t, "libonnxruntime.test", bytes.Repeat([]byte("runtime "), 4096))}},
		Models: []*SafetyManifestModel{
			{Name: SafetyModelPromptGuard22M, Publisher: "Test", License: "MIT", MemoryMinByteCount: 1 << 30, DeviceClasses: []InferDeviceClass{InferDeviceClassPhone}, ThresholdBasisPoints: 2000, Auto: auto,
				Model: host.pin(t, "Llama-Prompt-Guard-2-22M-ur-int8.onnx", bytes.Repeat([]byte("22m weights "), 8192)), Vocabulary: vocabulary},
			{Name: SafetyModelPromptGuard86M, Publisher: "Test", License: "MIT", MemoryMinByteCount: 1 << 30, DeviceClasses: []InferDeviceClass{InferDeviceClassLaptop, InferDeviceClassDesktop}, ThresholdBasisPoints: 1800, Auto: auto,
				Model: host.pin(t, "Llama-Prompt-Guard-2-86M-ur-int8.onnx", bytes.Repeat([]byte("86m weights "), 16384)), Vocabulary: vocabulary},
		},
	}
	data, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseSafetyManifest(data, DefaultSafetySettings())
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// A store on host's transport for a device of class on platform; a desktop keeps an engine directory, a phone none.
func newTestSafetyStore(t *testing.T, host *testSafetyReleaseHost, manifest *SafetyManifest, platform string, class InferDeviceClass, local string) *SafetyModelStore {
	t.Helper()
	engineDirectory := ""
	if class != InferDeviceClassPhone {
		engineDirectory = InferEngineDirectory(local)
	}
	store, err := NewSafetyModelStore(&SafetyModelStoreArgs{
		Manifest: manifest,
		Device: func(ctx context.Context) (*InferDeviceCapabilities, error) {
			return &InferDeviceCapabilities{Platform: platform, Class: class, MemoryByteCount: 16 * 1024 * 1024 * 1024}, nil
		},
		ModelDirectory:  InferModelDirectory(local),
		EngineDirectory: engineDirectory,
		ApiUrl:          host.server.URL,
		Transport:       host.server.Client().Transport,
		InferSettings:   host.inferSettings,
		FreeByteCount: func(directory string) (int64, error) {
			return 1024 * 1024 * 1024 * 1024, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return store
}

// A desktop's fetch: the runtime to the engine's safety directory, the 86M, its vocabulary and the table to the
// models', each reported to its whole size; Ready only after; the set's tokenizer and table parsed; the pins the engine
// scorer reads.
func TestSafetyModelStoreFetchesAndVerifies(t *testing.T) {
	platform := testSafetyDesktopPlatform(t)
	host := newTestSafetyReleaseHost(t)
	local := t.TempDir()
	store := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, platform, true), platform, InferDeviceClassDesktop, local)
	if store.Ready() {
		t.Fatal("ready before a fetch")
	}
	if _, err := store.Classifier(); !errors.Is(err, ErrSafetyUnavailable) {
		t.Fatalf("a classifier before a fetch: %v", err)
	}
	whole := map[string]int64{}
	err := store.Fetch(context.Background(), func(progress *SafetyFetchProgress) {
		if progress.FileCount != 4 {
			t.Errorf("a fetch of %d files", progress.FileCount)
		}
		whole[progress.File] = max(whole[progress.File], progress.DoneByteCount)
	})
	if err != nil {
		t.Fatal(err)
	}
	set, err := store.Classifier()
	if err != nil || !store.Ready() {
		t.Fatalf("after a fetch: %v", err)
	}
	if set.Release != "2026.11.27-test" || set.Model.Name != SafetyModelPromptGuard86M || set.Model.ThresholdBasisPoints != 1800 {
		t.Errorf("the set %+v", set)
	}
	if filepath.Dir(set.ModelPath) != filepath.Join(InferModelDirectory(local), "safety") || set.Runtime == nil ||
		filepath.Dir(set.Runtime.Path) != filepath.Join(InferEngineDirectory(local), "safety") || set.Runtime.ApiVersion != 22 {
		t.Errorf("the files at %s and %+v", set.ModelPath, set.Runtime)
	}
	if ids, err := set.Tokenizer.Encode("ab"); err != nil || !slices.Equal(ids, []int64{9}) || set.Confusables.EntryCount() != 13 {
		t.Errorf("the vocabulary and table: %v, %v, %d", ids, err, set.Confusables.EntryCount())
	}
	runtimeFile := store.manifest.RuntimeFor(platform).Library
	for _, file := range []*SafetyManifestFile{runtimeFile, store.manifest.Models[1].Model, store.manifest.Models[1].Vocabulary, store.manifest.Confusables} {
		if whole[file.Name] != file.ByteCount {
			t.Errorf("%s reported %d of %d bytes", file.Name, whole[file.Name], file.ByteCount)
		}
	}
	if sha, err := store.ModelSha256(context.Background(), set.ModelPath); err != nil || sha != set.ModelSha256 {
		t.Errorf("the model's pin: %s, %v", sha, err)
	}
	if _, err := store.ModelSha256(context.Background(), set.ModelPath+".other"); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("another path's pin: %v", err)
	}
	if runtime, err := store.Runtime(context.Background()); err != nil || runtime.Path != set.Runtime.Path {
		t.Errorf("the runtime: %+v, %v", runtime, err)
	}
	parts, err := os.ReadDir(filepath.Join(InferModelDirectory(local), "safety", safetyPartDirectoryName))
	if err != nil || len(parts) != 0 {
		t.Errorf("parts left: %v", parts)
	}
	// a second fetch keeps what is in place on its pin and asks the host for nothing
	host.taken()
	if err := store.Fetch(context.Background(), nil); err != nil || len(host.taken()) != 0 {
		t.Errorf("a second fetch: %v", err)
	}
}

// A phone fetches the 22M, its vocabulary and the table, and no runtime, which its app embeds.
func TestSafetyModelStoreOnAPhone(t *testing.T) {
	host := newTestSafetyReleaseHost(t)
	store := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", true), "ios/arm64", InferDeviceClassPhone, t.TempDir())
	if err := store.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	set, err := store.Classifier()
	if err != nil || set.Model.Name != SafetyModelPromptGuard22M || set.Runtime != nil {
		t.Fatalf("a phone's set %+v, %v", set, err)
	}
	for _, request := range host.taken() {
		if strings.HasPrefix(request, "libonnxruntime") {
			t.Errorf("a phone fetched the runtime")
		}
	}
	if _, err := store.Runtime(context.Background()); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("a phone's runtime: %v", err)
	}
}

// A cut leaves the chunks that came, which the next fetch does not ask for again.
func TestSafetyModelStoreResumesAfterACut(t *testing.T) {
	host := newTestSafetyReleaseHost(t)
	manifest := testSafetyStoreManifest(t, host, "linux/amd64", true)
	model := manifest.ModelFor(InferDeviceClassPhone).Model
	host.set(func() { host.refuseOnce[model.Name] = 5 })
	local := t.TempDir()
	store := newTestSafetyStore(t, host, manifest, "ios/arm64", InferDeviceClassPhone, local)
	if err := store.Fetch(context.Background(), nil); !errors.Is(err, ErrSafetyUnavailable) || !errors.Is(err, ErrInferDownloadUnavailable) {
		t.Fatalf("a cut fetch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(InferModelDirectory(local), "safety", model.Name)); !errors.Is(err, os.ErrNotExist) || store.Ready() {
		t.Fatalf("after the cut: ready %t, %v", store.Ready(), err)
	}
	host.taken()
	if err := store.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	asked := []string{}
	for _, request := range host.taken() {
		if strings.HasPrefix(request, model.Name+" ") {
			asked = append(asked, strings.TrimPrefix(request, model.Name+" "))
		}
	}
	if len(asked) == 0 || asked[0] != "5" {
		t.Errorf("the next fetch asked for %v, not from chunk 5 on", asked)
	}
	if !store.Ready() {
		t.Error("not ready after the resumed fetch")
	}
}

// A file whose bytes miss their pin is never put in place or loaded; the next fetch brings it.
func TestSafetyModelStoreRefusesACorruptedFile(t *testing.T) {
	host := newTestSafetyReleaseHost(t)
	manifest := testSafetyStoreManifest(t, host, "linux/amd64", true)
	model := manifest.ModelFor(InferDeviceClassPhone).Model
	host.set(func() { host.corrupt[model.Name] = true })
	local := t.TempDir()
	store := newTestSafetyStore(t, host, manifest, "ios/arm64", InferDeviceClassPhone, local)
	if err := store.Fetch(context.Background(), nil); !errors.Is(err, ErrSafetyUnavailable) || !errors.Is(err, ErrInferDownloadCorrupt) {
		t.Fatalf("a corrupted file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(InferModelDirectory(local), "safety", model.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is in place: %v", model.Name, err)
	}
	if _, err := store.Classifier(); store.Ready() || !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("a classifier from a corrupted file: %v", err)
	}
	host.set(func() { delete(host.corrupt, model.Name) })
	if err := store.Fetch(context.Background(), nil); err != nil || !store.Ready() {
		t.Fatalf("the next fetch: %v", err)
	}
}

// A file whose chunks fit its index and whose whole misses the manifest's SHA-256: an index that names another file is
// refused by its pin, and a file pinned to neither goes.
func TestSafetyModelStoreHoldsTheWholeToTheManifest(t *testing.T) {
	host := newTestSafetyReleaseHost(t)
	manifest := testSafetyStoreManifest(t, host, "linux/amd64", true)
	model := manifest.ModelFor(InferDeviceClassPhone).Model
	other := host.pin(t, "other.onnx", bytes.Repeat([]byte("bad weights "), 8192))
	host.set(func() { host.files[model.Sha256] = host.files[other.Sha256] })
	local := t.TempDir()
	store := newTestSafetyStore(t, host, manifest, "ios/arm64", InferDeviceClassPhone, local)
	if err := store.Fetch(context.Background(), nil); !errors.Is(err, ErrSafetyUnavailable) || store.Ready() {
		t.Fatalf("another file in the model's place: %v", err)
	}
	if _, err := os.Stat(filepath.Join(InferModelDirectory(local), "safety", model.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("it is in place: %v", err)
	}
}

// A release whose switch is off: verified, yet unavailable. A file off its pin once verified: unavailable at the next
// check, and fetched again.
func TestSafetyModelStoreSwitchOffAndAFileOffItsPin(t *testing.T) {
	host := newTestSafetyReleaseHost(t)
	off := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", false), "ios/arm64", InferDeviceClassPhone, t.TempDir())
	if err := off.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := off.Classifier(); !off.Ready() || !errors.Is(err, ErrSafetyUnavailable) || !strings.Contains(err.Error(), "automatic approvals off") {
		t.Errorf("the switch off: %v", err)
	}
	local := t.TempDir()
	store := newTestSafetyStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", true), "ios/arm64", InferDeviceClassPhone, local)
	if err := store.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	set, err := store.Classifier()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(set.ModelPath, []byte("other weights"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := store.Check(context.Background()); !errors.Is(err, ErrSafetyUnavailable) {
		t.Fatalf("a check of a file off its pin: %v", err)
	}
	if _, err := store.Classifier(); store.Ready() || !errors.Is(err, ErrSafetyUnavailable) || !strings.Contains(err.Error(), "not on its pin") {
		t.Errorf("after a file left its pin: %v", err)
	}
	if _, err := store.ModelSha256(context.Background(), set.ModelPath); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("the pin of a file off its pin: %v", err)
	}
	host.taken()
	if err := store.Fetch(context.Background(), nil); err != nil || !store.Ready() {
		t.Fatalf("a fetch over a file off its pin: %v", err)
	}
	if !slices.Contains(host.taken(), set.Model.Model.Name+" 0") {
		t.Errorf("the file off its pin was not fetched again")
	}
}

// A device that runs no classifier fetches nothing and is unavailable, saying why; and a build pinning no classifier,
// or none for this platform, is unavailable without asking the host.
func TestSafetyModelStoreUnavailableWithoutABuild(t *testing.T) {
	host := newTestSafetyReleaseHost(t)
	manifest := testSafetyStoreManifest(t, host, "linux/amd64", true)
	excluded, err := NewSafetyModelStore(&SafetyModelStoreArgs{
		Manifest: manifest,
		Device: func(ctx context.Context) (*InferDeviceCapabilities, error) {
			return &InferDeviceCapabilities{Platform: "linux/amd64", Class: InferDeviceClassDesktop}, nil
		},
		ModelDirectory: InferModelDirectory(t.TempDir()),
		Excluded:       "a tagged sidecar runs no classifier",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := excluded.Fetch(context.Background(), nil); !errors.Is(err, ErrSafetyUnavailable) || !strings.Contains(err.Error(), "tagged") {
		t.Errorf("an excluded device's fetch: %v", err)
	}
	if _, err := excluded.Classifier(); !errors.Is(err, ErrSafetyUnavailable) {
		t.Errorf("an excluded device's classifier: %v", err)
	}
	source, err := SafetyReleaseManifest(DefaultSafetySettings())
	if err != nil {
		t.Fatal(err)
	}
	for _, store := range []*SafetyModelStore{
		newTestSafetyStore(t, host, source, "ios/arm64", InferDeviceClassPhone, t.TempDir()),
		newTestSafetyStore(t, host, manifest, "windows/amd64", InferDeviceClassDesktop, t.TempDir()),
	} {
		if err := store.Fetch(context.Background(), nil); !errors.Is(err, ErrSafetyUnavailable) || !strings.Contains(err.Error(), "pins no classifier") {
			t.Errorf("no build: %v", err)
		}
	}
	if requests := host.taken(); len(requests) != 0 {
		t.Errorf("requests reached the host: %v", requests)
	}
}

// What one store fetched another verifies in place, with no network: a daemon's start.
func TestSafetyModelStoreChecksFilesInPlace(t *testing.T) {
	host := newTestSafetyReleaseHost(t)
	manifest := testSafetyStoreManifest(t, host, "linux/amd64", true)
	local := t.TempDir()
	if err := newTestSafetyStore(t, host, manifest, "ios/arm64", InferDeviceClassPhone, local).Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	host.taken()
	restarted := newTestSafetyStore(t, host, manifest, "ios/arm64", InferDeviceClassPhone, local)
	if err := restarted.Check(context.Background()); err != nil || !restarted.Ready() {
		t.Fatalf("a check in place: %v", err)
	}
	if requests := host.taken(); len(requests) != 0 {
		t.Errorf("a check reached the host: %v", requests)
	}
}

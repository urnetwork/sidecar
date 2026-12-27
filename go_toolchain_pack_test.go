//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar/goapp"
)

// The api's model files as the download reads them, by SHA-256.
type goToolchainTestApi struct {
	index *InferModelIndex

	stateLock sync.Mutex
	content   []byte
	// each chunk's requests, and the one after which the connection is gone, 0 for never
	chunkCounts map[int]int
	lastChunks  int
}

func (self *goToolchainTestApi) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	answer := func(status int, body []byte) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)), Request: request}, nil
	}
	if request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" {
		return nil, errors.New("a credential went with the download")
	}
	rest, ok := strings.CutPrefix(request.URL.Path, "/compute/models/"+self.index.FileSha256()+"/chunks/")
	n, err := strconv.Atoi(rest)
	if !ok || err != nil {
		return answer(http.StatusNotFound, nil)
	}
	if self.lastChunks != 0 && self.lastChunks <= len(self.chunkCounts) && self.chunkCounts[n] == 0 {
		return nil, errors.New("the connection is gone")
	}
	self.chunkCounts[n] += 1
	chunk, _ := self.index.Chunk(n)
	return answer(http.StatusOK, self.content[chunk.Offset:chunk.Offset+chunk.ByteCount])
}

func newGoToolchainTestApi(t *testing.T, byteCount int) (*goToolchainTestApi, *GoToolchainPin) {
	t.Helper()
	content := make([]byte, byteCount)
	for i := range content {
		content[i] = byte(i * 7 >> 3)
	}
	index, err := InferModelIndexBuild(bytes.NewReader(content), 1024*1024, DefaultInferSettings())
	if err != nil {
		t.Fatal(err)
	}
	return &goToolchainTestApi{index: index, content: content, chunkCounts: map[int]int{}},
		&GoToolchainPin{Id: "toolchain", GoVersion: goapp.ToolchainGoVersion, ByteCount: index.ByteCount(), Sha256: index.FileSha256(), IndexSha256: index.IndexSha256()}
}

func openGoToolchainForTest(t *testing.T, api *goToolchainTestApi, pin *GoToolchainPin, directory string) *GoToolchain {
	t.Helper()
	settings := DefaultInferSettings()
	settings.ModelChunkFetchConcurrency = 1
	toolchain, err := newGoToolchain(pin, &InferModelDownloadArgs{
		ApiUrl: "https://api.example", Transport: api, Directory: directory, Settings: settings, Log: NewNoopLogger(),
		FreeByteCount: func(string) (int64, error) { return 1 << 40, nil }, Index: func(string) []byte { return api.index.Bytes() },
	})
	if err != nil {
		t.Fatal(err)
	}
	return toolchain
}

// The compiler comes in parts that are checked, goes on after a break and a new start of the app, is whole only as the one
// file that the app names, and leaves when the person removes it. What another version of the app left goes too.
func TestGoToolchainDownloads(t *testing.T) {
	api, pin := newGoToolchainTestApi(t, 5*1024*1024+17)
	directory := filepath.Join(t.TempDir(), "go-toolchain")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	before := filepath.Join(directory, strings.Repeat("a", 64))
	if err := os.WriteFile(before, []byte("another app's pack"), 0o600); err != nil {
		t.Fatal(err)
	}
	toolchain := openGoToolchainForTest(t, api, pin, directory)
	if left := toolchain.LeftByteCount(); left != pin.ByteCount || toolchain.PackPath() != "" || toolchain.KeptByteCount() != 0 {
		t.Fatalf("before a download %d bytes are left of %d, at %q", left, pin.ByteCount, toolchain.PackPath())
	}
	if _, err := os.Stat(before); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("another version's pack stays: %v", err)
	}
	api.lastChunks = 2
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := toolchain.Fetch(ctx, func(doneByteCount int64, byteCount int64) {
		if doneByteCount == 2*1024*1024 {
			// the person ends the build
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || toolchain.PackPath() != "" {
		t.Fatalf("a download that was ended: %v, at %q", err, toolchain.PackPath())
	}

	api.lastChunks = 0
	toolchain = openGoToolchainForTest(t, api, pin, directory)
	if left := toolchain.LeftByteCount(); left != pin.ByteCount-2*1024*1024 || toolchain.KeptByteCount() != 2*1024*1024 {
		t.Fatalf("after a new start %d bytes are left", left)
	}
	told := int64(0)
	if err := toolchain.Fetch(t.Context(), func(doneByteCount int64, byteCount int64) { told = doneByteCount }); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(toolchain.PackPath())
	if err != nil || told != pin.ByteCount || hex.EncodeToString(func() []byte { sum := sha256.Sum256(content); return sum[:] }()) != pin.Sha256 {
		t.Fatalf("the pack is %d bytes, told %d: %v", len(content), told, err)
	}
	for n, count := range api.chunkCounts {
		if count != 1 {
			t.Errorf("part %d was fetched %d times", n, count)
		}
	}
	if err := toolchain.Remove(t.Context()); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 || toolchain.LeftByteCount() != pin.ByteCount {
		t.Fatalf("after its removal %d files stay, %v", len(entries), err)
	}
}

// Bytes that aren't the ones the app names are never a compiler, whoever sent them.
func TestGoToolchainTakesNoOtherFile(t *testing.T) {
	api, pin := newGoToolchainTestApi(t, 2*1024*1024)
	api.content = bytes.Clone(api.content)
	api.content[len(api.content)-1] ^= 1
	toolchain := openGoToolchainForTest(t, api, pin, filepath.Join(t.TempDir(), "go-toolchain"))
	if err := toolchain.Fetch(t.Context(), func(int64, int64) {}); !errors.Is(err, ErrGoToolchainCorrupt) || toolchain.PackPath() != "" {
		t.Fatalf("other bytes: %v, at %q", err, toolchain.PackPath())
	}
}

// What the app asks for is made from the compiler and the ur package that this source has.
func TestReleaseGoToolchainPinIsThisSource(t *testing.T) {
	pin := ReleaseGoToolchainPin()
	if pin == nil || pin.GoVersion != goapp.ToolchainGoVersion {
		t.Fatalf("the pin is %+v, and the apps name %s", pin, goapp.ToolchainGoVersion)
	}
	sums, err := os.ReadFile(filepath.Join("cmd", "gotoolchain", "toolchain.sum"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sums), fmt.Sprintf("\ngo-tool.wasm %s\n", pin.ToolSha256)) {
		t.Errorf("the pack's compiler is %s, and toolchain.sum has another: go run ./cmd/gotoolchainpack -pin", pin.ToolSha256)
	}
	released, err := InferReleasedModelFiles()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(released, func(file *InferReleasedModelFile) bool {
		return file.Sha256 == pin.Sha256 && file.IndexSha256 == pin.IndexSha256 && file.ByteCount == pin.ByteCount
	}) {
		t.Error("the api isn't told to hold the pack: infer_manifest_released.json, which gotoolchainpack -pin writes")
	}
	bridge, err := GoToolchainBridgeSum(os.DirFS("ur"))
	if err != nil || bridge != pin.BridgeSum {
		t.Errorf("the ur package is %s, %v, and the pack's %s: go run ./cmd/gotoolchainpack -pin", bridge, err, pin.BridgeSum)
	}
	toolchain := openGoToolchainForTest(t, &goToolchainTestApi{}, pin, t.TempDir())
	file, err := toolchain.file()
	if err != nil {
		t.Fatal(err)
	}
	if index, err := ParseInferModelIndex(goToolchainPackIndex, file.file, DefaultInferSettings()); err != nil || index.ByteCount() != pin.ByteCount {
		t.Errorf("the pack's index: %v", err)
	}
}

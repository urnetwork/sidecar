//go:build !js && !ios_extension && !sidecar_http

// CTEST-M13-07's page fixture. A Go frame driver runs a Go/Wasm page under
// Node, using the native model downloader for the absent browser download
// host. The fake API serves only a synthetic pinned model and records every
// index and chunk request. The same cache directory survives a page reload.
package computetest

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

const (
	pageModelFixture       = "fixture model for Gemma 4 E2B"
	pageChunkByteCount     = 8
	pageModelApi           = "https://model-api.compute.example"
	pageWorkerStartTimeout = 90 * time.Second
	pageWorkerRunTimeout   = 60 * time.Second
)

//go:embed testdata/pageworker/main.go
var pageWorkerSource []byte

// The shared model cache and each successive page Worker. Go's stdin/stdout
// bridge stands in for the browser frame's MessagePort. The real downloader
// and a fake engine are the host operations behind it.
type PageWorld struct {
	t          testing.TB
	wasmPath   string
	cachePath  string
	api        *pageModelApiFixture
	settings   *sidecar.InferSettings
	download   *sidecar.InferModelDownload
	file       *sidecar.InferManifestModelFile
	worker     *pageWorker
	modelLoads int
	// Extra host operations are provided only by scenarios that use them.
	host func(ctx context.Context, method string, request json.RawMessage) (any, error)
}

// Builds and starts the private page fixture on a fresh model cache. Node is
// the same runtime used by the Sidecar Go/Wasm build checks.
func NewPageWorld(t testing.TB) *PageWorld {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("the Go/Wasm page fixture needs Node in PATH")
	}
	root := t.TempDir()
	sourcePath := filepath.Join(root, "main.go")
	if err := os.WriteFile(sourcePath, pageWorkerSource, 0o600); err != nil {
		t.Fatal(err)
	}
	wasmPath := filepath.Join(root, "page.wasm")
	ctx, cancel := context.WithTimeout(t.Context(), pageWorkerStartTimeout)
	defer cancel()
	build := exec.CommandContext(ctx, "go", "build", "-o", wasmPath, sourcePath)
	build.Dir = root
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm", "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=", "GOPROXY=off", "GOSUMDB=off")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build page fixture: %v\n%s", err, output)
	}
	settings := sidecar.DefaultInferSettings()
	settings.ModelChunkMinByteCount = 1
	settings.ModelChunkFetchConcurrency = 1
	settings.ModelApiUnreachableCount = 1
	settings.ModelFetchRetryInterval = 0
	settings.ModelHubFallback = false
	index, err := sidecar.InferModelIndexBuild(strings.NewReader(pageModelFixture), pageChunkByteCount, settings)
	if err != nil {
		t.Fatal(err)
	}
	self := &PageWorld{
		t:         t,
		wasmPath:  wasmPath,
		cachePath: filepath.Join(root, "models"),
		settings:  settings,
		api:       &pageModelApiFixture{index: index, dropChunk: -1, alteredChunk: -1, unavailableChunk: -1},
		file: &sidecar.InferManifestModelFile{
			InferManifestFile: sidecar.InferManifestFile{
				Name: "fixture-gemma-4-e2b.litertlm", Sha256: index.FileSha256(), ByteCount: index.ByteCount(),
			},
			IndexSha256: index.IndexSha256(),
		},
	}
	t.Cleanup(func() { self.closeWorker() })
	self.Reload()
	return self
}

// Replaces the page process and the downloader while keeping the private
// cache. No state from a previous wasm heap participates in recovery.
func (self *PageWorld) Reload() {
	self.t.Helper()
	self.closeWorker()
	download, err := sidecar.NewInferModelDownload(&sidecar.InferModelDownloadArgs{
		ApiUrl: pageModelApi, Transport: self.api, Directory: self.cachePath, Settings: self.settings,
		Clock:         sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		FreeByteCount: func(string) (int64, error) { return 1024 * 1024, nil },
	})
	if err != nil {
		self.t.Fatal(err)
	}
	self.download = download
	self.worker = startPageWorker(self.t, self.wasmPath)
}

// Finishes the Node process and reports unexpected exit after joining it.
func (self *PageWorld) closeWorker() {
	if self.worker == nil {
		return
	}
	worker := self.worker
	self.worker = nil
	_ = worker.input.Close()
	err := worker.cmd.Wait()
	worker.cancel()
	if err != nil {
		self.t.Errorf("page fixture exited: %v\n%s", err, worker.log.String())
	}
}

// One request, progress event or reply on the frame and host transports.
type pageMessage struct {
	Id     int             `json:"id"`
	Kind   string          `json:"kind"`
	Method string          `json:"method,omitempty"`
	Data   json.RawMessage `json:"data,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// One Node process running the fixture's js/wasm build through Go's runner.
type pageWorker struct {
	cmd     *exec.Cmd
	input   io.WriteCloser
	encoder *json.Encoder
	decoder *json.Decoder
	cancel  context.CancelFunc
	log     bytes.Buffer
	nextId  int
}

// Starts a bounded worker process with only the frame transport connected.
func startPageWorker(t testing.TB, wasmPath string) *pageWorker {
	t.Helper()
	// Ask the go command that built the guest: a test binary built with -trimpath has no runtime.GOROOT.
	goroot, err := exec.CommandContext(t.Context(), "go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatalf("go env GOROOT: %v", err)
	}
	runner := filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec_node.js")
	ctx, cancel := context.WithTimeout(context.Background(), pageWorkerRunTimeout)
	worker := &pageWorker{cancel: cancel, cmd: exec.CommandContext(ctx, "node", "--stack-size=8192", runner, wasmPath)}
	// The Go Wasm guest runs on one thread.
	worker.cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
	worker.cmd.Stderr = &worker.log
	input, err := worker.cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	output, err := worker.cmd.StdoutPipe()
	if err != nil {
		cancel()
		_ = input.Close()
		t.Fatal(err)
	}
	worker.input = input
	worker.encoder = json.NewEncoder(input)
	worker.decoder = json.NewDecoder(output)
	if err := worker.cmd.Start(); err != nil {
		cancel()
		_ = input.Close()
		_ = output.Close()
		t.Fatal(err)
	}
	return worker
}

// Drives one frame request through Node, including its callbacks to the host.
// The returned error is the page's answer. A transport failure fails the test.
func (self *PageWorld) call(method string, args any, result any, progress func(pageProgress)) error {
	self.t.Helper()
	worker := self.worker
	worker.nextId++
	id := worker.nextId
	send := func(kind string, method string, value any, replyError error) {
		data, err := json.Marshal(value)
		if err != nil {
			self.t.Fatal(err)
		}
		message := &pageMessage{Id: id, Kind: kind, Method: method, Data: data}
		if replyError != nil {
			message.Error = replyError.Error()
		}
		if err := worker.encoder.Encode(message); err != nil {
			self.t.Fatalf("send %s %s: %v", method, kind, err)
		}
	}
	send("frame", method, args, nil)
	hostCalled := false
	for {
		var message pageMessage
		if err := worker.decoder.Decode(&message); err != nil {
			self.t.Fatalf("read page %s: %v", method, err)
		}
		if message.Id != id {
			self.t.Fatalf("page reply id=%d, want %d", message.Id, id)
		}
		switch message.Kind {
		case "host":
			if hostCalled || message.Method != method {
				self.t.Fatalf("unexpected callback from %s: %+v", method, message)
			}
			hostCalled = true
			result, err := self.callHost(self.t.Context(), message, func(update pageProgress) {
				send("progress", "", update, nil)
			})
			send("result", "", result, err)
		case "progress":
			var update pageProgress
			if err := json.Unmarshal(message.Data, &update); err != nil {
				self.t.Fatal(err)
			}
			if progress != nil {
				progress(update)
			}
		case "result":
			if message.Error != "" {
				return errors.New(message.Error)
			}
			if result != nil {
				if err := json.Unmarshal(message.Data, result); err != nil {
					self.t.Fatal(err)
				}
			}
			return nil
		default:
			self.t.Fatalf("unexpected page reply: %+v", message)
		}
	}
}

// What the page sees from the real download, with the result of an attempted
// open while the download owns the file's slot.
type pageProgress struct {
	DoneChunkCount int
	ChunkCount     int
	DoneByteCount  int64
	ByteCount      int64
	OpenRefused    bool
}

// Supplies fixture host operations. Every reported progress update checks
// the native open guard before allowing the fake engine to see any model.
func (self *PageWorld) callHost(ctx context.Context, message pageMessage, progress func(pageProgress)) (any, error) {
	switch message.Method {
	case "download", "open-model":
		file, err := self.download.File(self.file)
		if err != nil {
			return nil, err
		}
		if message.Method == "download" {
			_, err := self.download.Fetch(ctx, self.file, func(update *sidecar.InferModelDownloadProgress) {
				opened, openErr := file.OpenWhole(ctx)
				if opened != nil {
					opened.Close()
				}
				progress(pageProgress{
					DoneChunkCount: update.DoneChunkCount, ChunkCount: update.ChunkCount,
					DoneByteCount: update.DoneByteCount, ByteCount: update.ByteCount,
					OpenRefused: errors.Is(openErr, sidecar.ErrInferModelNotWhole),
				})
			})
			if errors.Is(err, sidecar.ErrInferDownloadUnavailable) {
				return nil, errors.New("download_unavailable")
			}
			return nil, err
		}
		opened, err := file.OpenWhole(ctx)
		if errors.Is(err, sidecar.ErrInferModelNotWhole) {
			return nil, errors.New("model_not_whole")
		}
		if err != nil {
			return nil, err
		}
		defer opened.Close()
		digest := sha256.New()
		byteCount, err := io.Copy(digest, opened)
		if err != nil {
			return nil, err
		}
		if fmt.Sprintf("%x", digest.Sum(nil)) != self.file.Sha256 {
			return nil, errors.New("the fake engine opened different weights")
		}
		self.modelLoads++
		return byteCount, nil
	default:
		if self.host == nil {
			return nil, fmt.Errorf("unconfigured page host method %s", message.Method)
		}
		return self.host(ctx, message.Method, message.Data)
	}
}

// A private in-process model route. It observes only anonymous GETs and can
// cut a chunk response, answer it with 503, or alter one response at the same size.
type pageModelApiFixture struct {
	index *sidecar.InferModelIndex

	stateLock            sync.Mutex
	chunkNumbers         []int
	dropChunk            int
	alteredChunk         int
	unavailableChunk     int
	unavailableResponses int
	badRequests          []string
}

// Changes fault conditions at a completed frame command boundary.
func (self *pageModelApiFixture) setFaults(dropChunk int, alteredChunk int) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.dropChunk, self.alteredChunk = dropChunk, alteredChunk
}

// Sets the chunk route to refuse while unavailable, or restores it at -1.
// Returns the number of unavailable responses sent so far.
func (self *pageModelApiFixture) setUnavailableChunk(chunk int) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.unavailableChunk = chunk
	return self.unavailableResponses
}

// Returns every chunk the downloader requested, in request order.
func (self *pageModelApiFixture) requests() ([]int, []string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.chunkNumbers), slices.Clone(self.badRequests)
}

// Serves the pinned model's anonymous API routes without any socket or DNS.
func (self *pageModelApiFixture) RoundTrip(request *http.Request) (*http.Response, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, header := range []string{"Authorization", "Cookie", "Dpop", "X-Ur-Intended-Network-Id"} {
		if request.Header.Get(header) != "" {
			self.badRequests = append(self.badRequests, header)
			return nil, errors.New("credential on model request")
		}
	}
	if request.Method != http.MethodGet || request.URL.Scheme+"://"+request.URL.Host != pageModelApi || request.URL.RawQuery != "" {
		self.badRequests = append(self.badRequests, request.Method+" "+request.URL.String())
		return nil, errors.New("request outside the model fixture")
	}
	prefix := "/compute/models/" + self.index.FileSha256()
	data := self.index.Bytes()
	var body io.Reader
	if request.URL.Path == prefix+"/index" {
		body = bytes.NewReader(data)
	} else {
		suffix, matched := strings.CutPrefix(request.URL.Path, prefix+"/chunks/")
		n, err := strconv.Atoi(suffix)
		chunk, found := self.index.Chunk(n)
		if !matched || err != nil || !found {
			self.badRequests = append(self.badRequests, request.URL.Path)
			return nil, errors.New("unknown model fixture route")
		}
		self.chunkNumbers = append(self.chunkNumbers, n)
		if n == self.unavailableChunk {
			self.unavailableResponses++
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: make(http.Header), Body: http.NoBody}, nil
		}
		data = []byte(pageModelFixture[chunk.Offset : chunk.Offset+chunk.ByteCount])
		if n == self.alteredChunk {
			data[0] ^= 1
			self.alteredChunk = -1
		}
		body = bytes.NewReader(data)
		if n == self.dropChunk {
			body = io.MultiReader(bytes.NewReader(data[:len(data)/2]), iotest.ErrReader(io.ErrUnexpectedEOF))
		}
	}
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), ContentLength: int64(len(data)), Body: io.NopCloser(body)}, nil
}

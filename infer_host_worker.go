//go:build !ios_extension && !sidecar_http

// ur.io's local engine as this Sidecar's host (DESIGN-COMPUTE §6.5's In the browser block, CO-47 to CO-49;
// INFER-M13-02): InferWorkerHost, a SidecarLocalInferenceHost and the inferModelStore beside it over messages to
// Workers of the key origin's, which run LiteRT-LM's web engine and keep the model files in the browser's storage. The
// Workers hold no key: what goes to them is a request and a model file's pins, and what comes back is text and counts.
// The page's own program carries the messages (InferWorkerPort), so all of this is plain Go that any leg builds and tests.
//
//   - One Worker does one job, and closing its port ends it, whatever it was doing: an engine Worker holds one loaded
//     model, from its load to its unload, and a files Worker looks at the storage, or fetches or deletes one file. So a
//     model's memory is free once its Worker is gone, a hung engine is always stopped, and a download is stopped by
//     ending it, its checked chunks kept.
//   - The host is made only once a files Worker said what this browser can run and which files it holds, so
//     Capabilities, FileState and a listing answer from memory. Each files Worker says at its end what the storage holds.
//   - A whole file's path is its SHA-256, by which the Worker finds it. A browser may delete files at any time: a load
//     that finds none says so, and the file reads absent.
//   - A Worker lost while its model is loaded fails the call in flight engine_failed, which the Harness asks once more
//     (harness_retry.go), and the model is loaded again in a new Worker at its next call.
//
// A message is one JSON object. To a Worker:
//
//	{"op": "look"}                                       files: what this browser can run, and what the storage holds
//	{"op": "fetch", "file", "index", "api_url", "settings"}  files: inferWorkerFetch
//	{"op": "remove", "file": {"sha256"}}                 files
//	{"op": "load", "file": {"sha256"}, "settings"}       engine: SidecarLocalInferenceHost's Load settings
//	{"op": "generate", "generation": n, "request"}       engine: SidecarLocalInferenceHost's Generate request
//	{"op": "cancel", "generation": n}                    engine: stops generation n if it still runs; may come again
//
// Every op but cancel is answered by any count of {"event"}, an InferEvent of a generation or a fetch's progress, and then
// one {"end"} or {"error": {"code", "message", "reason", "chunk"}}, each with "storage" where the op changed or read it.
// A message with neither says only that the Worker is at work.

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// What a port's Worker is for.
type InferWorkerKind string

const (
	// One loaded model, and its generations.
	InferWorkerKindEngine InferWorkerKind = "engine"
	// One look at the model files, one fetch or one removal.
	InferWorkerKindFiles InferWorkerKind = "files"
)

// One Worker, as the page's program reaches it. Send and Close may be called from any goroutine, Next from one.
type InferWorkerPort interface {
	Send(message []byte)
	// The next message, waiting for it, or nil and a word for why the Worker is gone, after which it isn't called again.
	// What came before the end is given first.
	Next() ([]byte, string)
	// Ends the Worker, once however often it is called.
	Close()
}

// What NewInferWorkerHost builds on.
type InferWorkerHostArgs struct {
	// Starts a Worker of kind. A Worker that doesn't start is a port that is already gone. Required.
	Open func(kind InferWorkerKind) InferWorkerPort
	// The api's base url, where the Worker fetches the model files, which its own policy holds it to.
	ApiUrl string
	// Nil for the defaults.
	Settings *InferSettings
	// Nil for real time.
	Clock Clock
}

// What a files Worker says that the browser's storage holds.
type inferWorkerStorage struct {
	// The bytes that the browser still gives this origin; nil where it doesn't say.
	FreeByteCount *int64             `json:"free_byte_count,omitempty"`
	Files         []*inferWorkerFile `json:"files"`
}

// One model file in the storage.
type inferWorkerFile struct {
	Sha256 string             `json:"sha256"`
	State  InferPullFileState `json:"state"`
	// The bytes of its chunks that are done.
	DoneByteCount int64 `json:"done_byte_count"`
}

// A file as an op names it: its pins for a fetch, else its SHA-256 alone.
type inferWorkerFilePins struct {
	Sha256      string `json:"sha256"`
	IndexSha256 string `json:"index_sha256,omitempty"`
	ByteCount   int64  `json:"byte_count,omitempty"`
}

// What bounds a fetch, from the InferSettings of the same names.
type inferWorkerFetchSettings struct {
	ChunkFetchConcurrency   int     `json:"chunk_fetch_concurrency"`
	ChunkRetryCount         int     `json:"chunk_retry_count"`
	ApiUnreachableCount     int     `json:"api_unreachable_count"`
	RateLimitedMaxCount     int     `json:"rate_limited_max_count"`
	IndexMaxByteCount       int     `json:"index_max_byte_count"`
	IndexTimeoutMs          int64   `json:"index_timeout_ms"`
	ChunkTimeoutMs          int64   `json:"chunk_timeout_ms"`
	FetchRetryIntervalMs    int64   `json:"fetch_retry_interval_ms"`
	RetryAfterMaxDurationMs int64   `json:"retry_after_max_duration_ms"`
	FreeSpaceMarginFraction float64 `json:"free_space_margin_fraction"`
	ChunkMinByteCount       int64   `json:"chunk_min_byte_count"`
	ChunkMaxByteCount       int64   `json:"chunk_max_byte_count"`
}

// One message to a Worker.
type inferWorkerRequest struct {
	Op   string               `json:"op"`
	File *inferWorkerFilePins `json:"file,omitempty"`
	// The file's chunk index where this build carries it, byte for byte, since its pin is over its bytes; empty asks the
	// api for it.
	Index  string `json:"index,omitempty"`
	ApiUrl string `json:"api_url,omitempty"`
	// inferWorkerFetchSettings of a fetch, or a load's inferHostLoadSettings.
	Settings json.RawMessage `json:"settings,omitempty"`
	// From 1 in each Worker, so a cancel that comes late stops no other generation.
	Generation uint64          `json:"generation,omitempty"`
	Request    json.RawMessage `json:"request,omitempty"`
}

// One message from a Worker: an event, the op's end, its error, or none of them.
type inferWorkerMessage struct {
	Event   json.RawMessage     `json:"event,omitempty"`
	End     *inferWorkerEnd     `json:"end,omitempty"`
	Error   *inferWorkerError   `json:"error,omitempty"`
	Storage *inferWorkerStorage `json:"storage,omitempty"`
}

// What an op ended with.
type inferWorkerEnd struct {
	// A look's: inferHostCapabilities.
	Capabilities json.RawMessage `json:"capabilities,omitempty"`
}

// Why an op failed, in the adapter's own words, never the engine's or the api's.
type inferWorkerError struct {
	// An InferErrorCode, an InferDownloadErrorCode, or inferWorkerErrorNotWhole.
	Code    string `json:"code"`
	Message string `json:"message"`
	// A look's: a word for what this browser lacks, by which the page chooses its text.
	Reason string `json:"reason,omitempty"`
	// The chunk a fetch stopped at, from 0; nil for the index or for none.
	Chunk *int `json:"chunk,omitempty"`
}

// A load that found no whole file.
const inferWorkerErrorNotWhole = "model_not_whole"

// How far a fetch is, as its events say it.
type inferWorkerProgress struct {
	ChunkCount     int   `json:"chunk_count"`
	DoneChunkCount int   `json:"done_chunk_count"`
	DoneByteCount  int64 `json:"done_byte_count"`
}

// One model that the core has loaded.
type inferWorkerModel struct {
	sha256   string
	settings json.RawMessage

	// under the host's lock: its Worker, nil where that is gone; the last generation, and whether it runs; and whether the
	// core let the model go
	port       InferWorkerPort
	generation uint64
	generating bool
	unloaded   bool
}

// ur.io's local engine: see the file comment. Safe for concurrent use.
type InferWorkerHost struct {
	open     func(kind InferWorkerKind) InferWorkerPort
	apiUrl   string
	settings *InferSettings
	clock    Clock
	// this browser's, as the look said it
	capabilities string

	stateLock     sync.Mutex
	freeByteCount *int64
	sha256Files   map[string]*inferWorkerFile
	handleModels  map[int64]*inferWorkerModel
	handleCount   int64
}

// The host, once a files Worker has said what this browser can run, within EngineCheckTimeout. A browser that can run no
// model is a model_refused *InferError whose Reason is the Worker's word for what it lacks.
func NewInferWorkerHost(ctx context.Context, args *InferWorkerHostArgs) (*InferWorkerHost, error) {
	settings := args.Settings
	if settings == nil {
		settings = DefaultInferSettings()
	}
	self := &InferWorkerHost{
		open:         args.Open,
		apiUrl:       args.ApiUrl,
		settings:     settings,
		clock:        clockOrReal(args.Clock),
		sha256Files:  map[string]*inferWorkerFile{},
		handleModels: map[int64]*inferWorkerModel{},
	}
	end, err := self.inFilesWorker(ctx, &inferWorkerRequest{Op: "look"}, settings.EngineCheckTimeout, nil)
	if err != nil {
		return nil, err
	}
	if len(end.Capabilities) == 0 {
		return nil, newInferError(InferErrorEngineFailed, "the browser's engine did not say what it can run")
	}
	self.capabilities = string(end.Capabilities)
	return self, nil
}

// So that a method that no longer fits is a build error, and not a host whose model files setHostStore passes over.
var (
	_ SidecarLocalInferenceHost = (*InferWorkerHost)(nil)
	_ inferModelStore           = (*InferWorkerHost)(nil)
)

// Sends request to port and reads it until the op ends, each event to event where it is not nil. An error is the
// Worker's, or engine_failed where the Worker is gone, sent what doesn't read, or said nothing for silenceTimeout,
// non-positive for any time. The port is closed after every engine_failed: nothing more can be asked of that Worker.
func (self *InferWorkerHost) ask(port InferWorkerPort, request *inferWorkerRequest, silenceTimeout time.Duration, event func(eventJson json.RawMessage) error) (*inferWorkerEnd, error) {
	fail := func(format string, a ...any) (*inferWorkerEnd, error) {
		port.Close()
		return nil, newInferError(InferErrorEngineFailed, format, a...)
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return fail("a message to the browser's engine does not encode")
	}
	port.Send(encoded)
	silent := atomic.Bool{}
	for {
		stop := func() bool { return false }
		if 0 < silenceTimeout {
			stop = self.clock.AfterFunc(silenceTimeout, func() {
				silent.Store(true)
				port.Close()
			})
		}
		data, gone := port.Next()
		stop()
		if data == nil {
			if silent.Load() {
				return fail("the browser's engine said nothing for %s", silenceTimeout)
			}
			return fail("the browser's engine is gone (%s)", gone)
		}
		if self.settings.EngineAnswerMaxByteCount < len(data) {
			return fail("the browser's engine sent a message past %d bytes", self.settings.EngineAnswerMaxByteCount)
		}
		message := &inferWorkerMessage{}
		if json.Unmarshal(data, message) != nil {
			return fail("the browser's engine sent a message that does not read")
		}
		if message.Storage != nil {
			self.setStorage(message.Storage)
		}
		switch {
		case message.Error != nil:
			err := message.Error.of(request)
			if InferErrorCodeOf(err) == InferErrorEngineFailed {
				port.Close()
			}
			return nil, err
		case message.End != nil:
			return message.End, nil
		case message.Event != nil && event != nil:
			if event(message.Event) != nil {
				return fail("the browser's engine sent an event that does not read")
			}
		}
	}
}

// The codes a Worker's error keeps, beside a download's; any other is engine_failed. capacity is a model that another tab
// holds.
var inferWorkerErrorCodes = []InferErrorCode{InferErrorCanceled, InferErrorCapacity, InferErrorContextLength, InferErrorModelRefused}

// The error as the core's, of the op that request asked: an *InferDownloadError for a download's code, else an
// *InferError.
func (self *inferWorkerError) of(request *inferWorkerRequest) error {
	switch code := InferDownloadErrorCode(self.Code); code {
	case InferDownloadErrorCorrupt, InferDownloadErrorUnavailable, InferDownloadErrorAbsent, InferDownloadErrorNoSpace:
		downloadErr := &InferDownloadError{Code: code, Chunk: -1, Message: self.Message}
		if request.File != nil {
			downloadErr.Sha256 = request.File.Sha256
		}
		if self.Chunk != nil {
			downloadErr.Chunk = *self.Chunk
		}
		return downloadErr
	}
	if self.Code == inferWorkerErrorNotWhole {
		return newInferError(InferErrorModelRefused, "the browser no longer holds the model's file: pull it again")
	}
	code := InferErrorCode(self.Code)
	if !slices.Contains(inferWorkerErrorCodes, code) {
		code = InferErrorEngineFailed
	}
	inferErr := newInferError(code, "%s", self.Message)
	inferErr.Reason = self.Reason
	return inferErr
}

// Takes what a files Worker, or a load, says that the storage holds, in place of what was known.
func (self *InferWorkerHost) setStorage(storage *inferWorkerStorage) {
	sha256Files := map[string]*inferWorkerFile{}
	for _, file := range storage.Files {
		if file != nil {
			sha256Files[file.Sha256] = file
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.freeByteCount = storage.FreeByteCount
	self.sha256Files = sha256Files
}

// What is known of the file, nil for none here.
func (self *InferWorkerHost) knownFile(sha256 string) *inferWorkerFile {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.sha256Files[sha256]
}

// Runs request in a files Worker of its own, which ends with it, or with ctx, whose error is answered then.
func (self *InferWorkerHost) inFilesWorker(ctx context.Context, request *inferWorkerRequest, silenceTimeout time.Duration, event func(eventJson json.RawMessage) error) (*inferWorkerEnd, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	port := self.open(InferWorkerKindFiles)
	defer port.Close()
	stop := context.AfterFunc(ctx, port.Close)
	defer stop()
	end, err := self.ask(port, request, silenceTimeout, event)
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return end, err
}

// See inferModelStore. The Worker holds the file's Web Lock, so a second fetch of it, in another tab too, waits for the
// first and finds the file whole.
func (self *InferWorkerHost) fetch(ctx context.Context, file *InferManifestModelFile, listener func(*InferModelDownloadProgress)) error {
	settings, err := json.Marshal(&inferWorkerFetchSettings{
		ChunkFetchConcurrency:   self.settings.ModelChunkFetchConcurrency,
		ChunkRetryCount:         self.settings.ModelChunkRetryCount,
		ChunkMinByteCount:       self.settings.ModelChunkMinByteCount,
		ChunkMaxByteCount:       self.settings.ModelChunkMaxByteCount,
		IndexMaxByteCount:       self.settings.ModelIndexMaxByteCount,
		ApiUnreachableCount:     self.settings.ModelApiUnreachableCount,
		RateLimitedMaxCount:     self.settings.ModelRateLimitedMaxCount,
		IndexTimeoutMs:          self.settings.ModelIndexTimeout.Milliseconds(),
		ChunkTimeoutMs:          self.settings.ModelChunkTimeout.Milliseconds(),
		FetchRetryIntervalMs:    self.settings.ModelFetchRetryInterval.Milliseconds(),
		RetryAfterMaxDurationMs: self.settings.ModelRetryAfterMaxDuration.Milliseconds(),
		FreeSpaceMarginFraction: self.settings.ModelFreeSpaceMarginFraction,
	})
	if err != nil {
		return err
	}
	request := &inferWorkerRequest{
		Op:       "fetch",
		File:     &inferWorkerFilePins{Sha256: file.Sha256, IndexSha256: file.IndexSha256, ByteCount: file.ByteCount},
		Index:    string(inferReleaseModelIndex(file.Sha256)),
		ApiUrl:   self.apiUrl,
		Settings: settings,
	}
	// a Worker bounds each request to the api itself, and a chunk may take minutes, so its silence says nothing
	_, err = self.inFilesWorker(ctx, request, 0, func(eventJson json.RawMessage) error {
		progress := &inferWorkerProgress{}
		if err := json.Unmarshal(eventJson, progress); err != nil {
			return err
		}
		self.setPart(file.Sha256, progress.DoneByteCount)
		if listener != nil {
			listener(&InferModelDownloadProgress{
				Sha256:         file.Sha256,
				ChunkCount:     progress.ChunkCount,
				DoneChunkCount: progress.DoneChunkCount,
				ByteCount:      file.ByteCount,
				DoneByteCount:  progress.DoneByteCount,
			})
		}
		return nil
	})
	if InferErrorCodeOf(err) == InferErrorEngineFailed {
		return &InferDownloadError{Code: InferDownloadErrorUnavailable, Sha256: file.Sha256, Chunk: -1, Message: "the browser stopped the download"}
	}
	return err
}

// Counts doneByteCount of the file as done while its fetch runs. A whole file stays whole until the fetch's end says
// otherwise.
func (self *InferWorkerHost) setPart(sha256 string, doneByteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if file := self.sha256Files[sha256]; file != nil && file.State == InferPullFileWhole {
		return
	}
	self.sha256Files[sha256] = &inferWorkerFile{Sha256: sha256, State: InferPullFilePart, DoneByteCount: doneByteCount}
}

// See inferModelStore.
func (self *InferWorkerHost) remove(ctx context.Context, file *InferManifestModelFile) error {
	_, err := self.inFilesWorker(ctx, &inferWorkerRequest{Op: "remove", File: &inferWorkerFilePins{Sha256: file.Sha256}}, 0, nil)
	return err
}

// See InferModelFiles: the file's SHA-256, by which the engine's Worker finds it and checks its whole mark at the load.
func (self *InferWorkerHost) WholePath(ctx context.Context, file *InferManifestModelFile) (string, error) {
	if self.fileState(file) != InferPullFileWhole {
		return "", ErrInferModelNotWhole
	}
	return file.Sha256, nil
}

// See inferModelStore.
func (self *InferWorkerHost) fileState(file *InferManifestModelFile) InferPullFileState {
	known := self.knownFile(file.Sha256)
	if known == nil {
		return InferPullFileAbsent
	}
	switch known.State {
	case InferPullFileWhole, InferPullFilePart:
		return known.State
	}
	return InferPullFileAbsent
}

// See inferModelStore.
func (self *InferWorkerHost) hasRoom(file *InferManifestModelFile) bool {
	leftByteCount := file.ByteCount
	if known := self.knownFile(file.Sha256); known != nil {
		leftByteCount = max(leftByteCount-known.DoneByteCount, 0)
	}
	freeByteCount := func() *int64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.freeByteCount
	}()
	return freeByteCount == nil || inferDownloadNeedByteCount(leftByteCount, file.ByteCount, self.settings) <= *freeByteCount
}

// See SidecarLocalInferenceHost: what the look said.
func (self *InferWorkerHost) Capabilities() string {
	return self.capabilities
}

// See SidecarLocalInferenceHost: modelPath is WholePath's.
func (self *InferWorkerHost) Load(modelPath string, settingsJson string) (int64, error) {
	model := &inferWorkerModel{sha256: modelPath, settings: json.RawMessage(settingsJson)}
	if _, err := self.modelPort(model); err != nil {
		return 0, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.handleCount += 1
	self.handleModels[self.handleCount] = model
	return self.handleCount, nil
}

// The port of model's Worker with the model loaded: the one it has, or a new one's, loaded within EngineLoadTimeout of
// the Worker's last word. For one call at a time, as the engine over this host makes them.
func (self *InferWorkerHost) modelPort(model *inferWorkerModel) (InferWorkerPort, error) {
	port := func() InferWorkerPort {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return model.port
	}()
	if port != nil {
		return port, nil
	}
	port = self.open(InferWorkerKindEngine)
	taken := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if model.unloaded {
			return false
		}
		model.port = port
		model.generation = 0
		return true
	}()
	if !taken {
		port.Close()
		return nil, newInferError(InferErrorEngineFailed, "the model was let go")
	}
	request := &inferWorkerRequest{Op: "load", File: &inferWorkerFilePins{Sha256: model.sha256}, Settings: model.settings}
	if _, err := self.ask(port, request, self.settings.EngineLoadTimeout, nil); err != nil {
		self.dropPort(model, port)
		return nil, err
	}
	return port, nil
}

// Ends the Worker of port, so that model's next call loads it in another.
func (self *InferWorkerHost) dropPort(model *inferWorkerModel, port InferWorkerPort) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if model.port == port {
			model.port = nil
		}
	}()
	port.Close()
}

// See SidecarLocalInferenceHost. It returns once the generation has ended.
func (self *InferWorkerHost) Generate(handle int64, requestJson string, listener SidecarLocalInferenceListener) error {
	model := func() *inferWorkerModel {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.handleModels[handle]
	}()
	if model == nil {
		return newInferError(InferErrorEngineFailed, "the model was let go")
	}
	last := &InferEvent{Kind: InferEventEnd}
	if err := self.generate(model, json.RawMessage(requestJson), listener); err != nil {
		last = &InferEvent{Kind: InferEventError, Error: inferErrorOf(err)}
	}
	encoded, err := json.Marshal(last)
	if err != nil {
		return err
	}
	listener.OnEvent(string(encoded))
	return nil
}

// Runs one generation on model, its events but the last to listener.
func (self *InferWorkerHost) generate(model *inferWorkerModel, request json.RawMessage, listener SidecarLocalInferenceListener) error {
	port, err := self.modelPort(model)
	if err != nil {
		return err
	}
	generation := func() uint64 {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		model.generation += 1
		model.generating = true
		return model.generation
	}()
	_, err = self.ask(port, &inferWorkerRequest{Op: "generate", Generation: generation, Request: request}, self.settings.HostWorkerSilenceTimeout, func(eventJson json.RawMessage) error {
		listener.OnEvent(string(eventJson))
		return nil
	})
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		model.generating = false
	}()
	if InferErrorCodeOf(err) == InferErrorEngineFailed {
		self.dropPort(model, port)
	}
	return err
}

// See SidecarLocalInferenceHost. One that comes before its generation has begun stops nothing: the engine over this host
// asks again until the generation ends.
func (self *InferWorkerHost) Cancel(handle int64) {
	port, generation := func() (InferWorkerPort, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		model := self.handleModels[handle]
		if model == nil || !model.generating {
			return nil, 0
		}
		return model.port, model.generation
	}()
	if port == nil {
		return
	}
	if encoded, err := json.Marshal(&inferWorkerRequest{Op: "cancel", Generation: generation}); err == nil {
		port.Send(encoded)
	}
}

// See SidecarLocalInferenceHost: the model's Worker ends, and its memory with it.
func (self *InferWorkerHost) Unload(handle int64) {
	port := func() InferWorkerPort {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		model := self.handleModels[handle]
		if model == nil {
			return nil
		}
		delete(self.handleModels, handle)
		model.unloaded = true
		port := model.port
		model.port = nil
		return port
	}()
	if port != nil {
		port.Close()
	}
}

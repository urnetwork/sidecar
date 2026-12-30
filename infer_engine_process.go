//go:build !ios_extension && !sidecar_http

// The daemon's side of the desktop engine (DESIGN-COMPUTE §6.5, D-INFER-2): InferEngineProcess, the InferLocalEngine
// ur's daemon sets on its Sidecar's router, which runs each local model in an ur-engine helper process of its own and
// speaks the helper's protocol to it (infer_engine_protocol.go).
//
// A helper starts beside ur (InferEngineProcessArgs.HelperPath; inside ur.app on macOS), confined by its OS to reading
// its engine and model files (infer_engine_confine.go), with only the arguments and the environment its args name, the
// confinement's directories before them, no descriptor but its stdio, and no key, token or keychain access: nothing the
// daemon holds reaches it but paths, pins and the conversation it answers. Where this host cannot confine one, as a
// Linux kernel without Landlock, Capabilities says why and the router lists no local model. One helper
// runs one loaded model, up to InferSettings.EngineProcessMaxCount at once and within the device's memory, the least
// recently used idle ones stopped to make room, and any stopped once no call has come to it for EngineIdleTimeout. A
// model's calls share its engines (infer_engine_share.go): up to one a desktop engine, two engines where the device has
// the memory for both, the rest waiting in arrival order, each call's start sent once it holds a slot.
//
// A crash, a leak, a hostile model file or a line past its bound ends the helper, never the daemon: every call on it
// answers engine_failed, and the model's next call starts a new helper. A canceled call returns at once; its slot is
// freed once the helper answers the cancel, or once EngineCancelTimeout passes, when the helper is ended.
//
// TryOnce starts a helper once with no model and ends it, when a page is about to offer this device's models or one is
// to be downloaded, so what this system or a sandbox around the app refuses is known before a person downloads
// gigabytes. One that went well is noted for this version and not repeated.
//
// Call runs one of the helper's extension methods, such as SAFE's classifier's, on a helper of its own with no model.
//
// Safe for concurrent use.

package sidecar

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// The helper's executable's name beside ur, with Windows' suffix.
func inferEngineHelperName() string {
	if runtime.GOOS == "windows" {
		return "ur-engine.exe"
	}
	return "ur-engine"
}

// What NewInferEngineProcess builds on.
type InferEngineProcessArgs struct {
	// The helper's executable; empty for ur-engine beside the running executable.
	HelperPath string
	// The folder the engine's library lies in; empty for the helper's own, where every release has it.
	LibraryDirectory string
	// The helper's arguments and its whole environment: nothing else is passed. Nil is none.
	HelperArgs []string
	HelperEnv  []string
	// Where the classifier's runtime and the models are pulled to (INFER-M11-06).
	EngineDirectory string
	ModelDirectory  string
	// The instance's state directory, which holds the two and which the helper must not read: once confined it proves
	// it cannot list it before it serves (infer_engine_confine.go).
	StateDirectory string
	// Where a model's whole file is found: the daemon's InferPull over ModelDirectory, whose download marks a file
	// whole (INFER-M11-11). Nil finds none, so every local call is refused as not pulled.
	Models InferModelFiles
	// The file that notes a trial which went well, for TryOnce; empty notes none, and each process tries for itself.
	TriedPath string
	// The file that keeps how fast this device reads its memory (infer_engine_speed.go); empty keeps none, and each
	// process measures for itself.
	SpeedPath string
	// The release manifest; nil for this build's.
	Manifest *InferManifest
	// The device; nil to read it from the OS.
	Capabilities *InferDeviceCapabilities
	// Nil for the defaults.
	Settings *InferSettings
	// Nil for real time.
	Clock Clock
	// Nil logs nothing.
	Log Logger
}

// The desktop engine (§6.5): see the file comment.
type InferEngineProcess struct {
	// its ordinary calls, and the question that gives way to them (infer_question_line.go)
	questions inferQuestionLine

	helperPath      string
	helperArgs      []string
	helperEnv       []string
	engineDirectory string
	modelDirectory  string
	confinement     *inferEngineConfinement
	// this device's platform, and the engine that the release has for it, nil for none
	platform string
	engine   *InferManifestEngine
	// the engine's files where the release has them, each with its pin
	libraries  []*inferEngineFile
	dawn       *inferEngineFile
	modelFiles InferModelFiles
	// whether this host can confine a helper: inferEngineConfineAvailable, a test's seam
	confineAvailable func() error
	capabilities     *InferDeviceCapabilities
	settings         *InferSettings
	clock            Clock
	log              Logger
	triedPath        string
	memoryRate       *inferMemoryRate

	// held while TryOnce sees whether a trial is due, never while one runs
	tryLock sync.Mutex
	// whether TryOnce has seen to it in this process, and the look it began: closed once that has its answer, nil for none
	tried bool
	trial chan struct{}

	stateLock sync.Mutex
	// the helper running each loaded model, by the model file's path
	models map[string]*inferEngineModelProcess
	// the helper Call uses, started at its first call
	methods *inferEngineHelperProcess
	// counts uses, for least recently used
	count  uint64
	closed bool
	// Check's last look: closed once it has its answer, nil where none was asked for; the answer; and the helper it runs
	checked  chan struct{}
	checkErr error
	checking *inferEngineHelperProcess
	// counts the looks
	checks uint64
}

// One loaded model's helper.
type inferEngineModelProcess struct {
	helper *inferEngineHelperProcess
	share  *inferEngineShare
	// closed once the load answered; handle and loadErr are set before
	loaded  chan struct{}
	handle  uint64
	loadErr error
	// calls holding or waiting for a slot, and when one last began
	users int
	used  uint64
	// the device memory its engines need
	memoryByteCount int64
}

// The desktop engine over args. Starts no helper until TryOnce or a call needs one.
func NewInferEngineProcess(args *InferEngineProcessArgs) (*InferEngineProcess, error) {
	if args == nil || args.EngineDirectory == "" || args.ModelDirectory == "" || args.StateDirectory == "" {
		return nil, errors.New("engine process: an engine, a model and a state directory")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultInferSettings()
	}
	helperPath := args.HelperPath
	if helperPath == "" {
		executable, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("engine process: where ur runs from: %w", err)
		}
		helperPath = inferEngineDefaultHelperPath(executable)
	}
	manifest := args.Manifest
	if manifest == nil {
		var err error
		manifest, err = InferReleaseManifest(settings)
		if err != nil {
			return nil, err
		}
	}
	libraryDirectory := args.LibraryDirectory
	if libraryDirectory == "" {
		libraryDirectory = filepath.Dir(helperPath)
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	if args.Capabilities != nil {
		platform = args.Capabilities.Platform
	}
	place := func(file *InferManifestEngineFile) *inferEngineFile {
		return &inferEngineFile{Path: filepath.Join(libraryDirectory, file.Name), Sha256: file.Sha256}
	}
	engine, libraries, dawn := manifest.Engine(platform), []*inferEngineFile{}, (*inferEngineFile)(nil)
	if engine != nil {
		for _, library := range engine.Libraries {
			libraries = append(libraries, place(library))
		}
		if engine.Dawn != nil {
			dawn = place(engine.Dawn)
		}
	}
	confinement := &inferEngineConfinement{
		EngineDirectory: filepath.Clean(args.EngineDirectory),
		ModelDirectory:  filepath.Clean(args.ModelDirectory),
		DeniedDirectory: filepath.Clean(args.StateDirectory),
	}
	for _, file := range inferEngineFilesOf(libraries, dawn) {
		confinement.LibraryPaths = append(confinement.LibraryPaths, file.Path)
	}
	if err := confinement.validate(); err != nil {
		return nil, fmt.Errorf("engine process: %w", err)
	}
	log := args.Log
	if log == nil {
		log = NewNoopLogger()
	}
	clock := clockOrReal(args.Clock)
	return &InferEngineProcess{
		helperPath:       helperPath,
		helperArgs:       slices.Clone(args.HelperArgs),
		helperEnv:        slices.Clone(args.HelperEnv),
		engineDirectory:  confinement.EngineDirectory,
		modelDirectory:   confinement.ModelDirectory,
		confinement:      confinement,
		platform:         platform,
		engine:           engine,
		libraries:        libraries,
		dawn:             dawn,
		modelFiles:       args.Models,
		confineAvailable: inferEngineConfineAvailable,
		capabilities:     args.Capabilities,
		settings:         settings,
		clock:            clock,
		log:              log,
		models:           map[string]*inferEngineModelProcess{},
		triedPath:        args.TriedPath,
		memoryRate:       newInferMemoryRate(manifest, args.SpeedPath, settings, clock, log),
	}, nil
}

// The engine's files, Dawn's among them where there is one.
func inferEngineFilesOf(libraries []*inferEngineFile, dawn *inferEngineFile) []*inferEngineFile {
	files := slices.Clone(libraries)
	if dawn != nil {
		files = append(files, dawn)
	}
	return files
}

// See InferLocalEngine: the device as the args gave it, else as its OS reports it, without a GPU this build's library does
// not compute on; an error where this host cannot run a confined helper, so the router lists local inference unavailable with why
// (§6.5). It waits for a Check that runs, EngineCheckWaitTimeout at most: a page and a remote call read it too.
func (self *InferEngineProcess) Capabilities(ctx context.Context) (*InferDeviceCapabilities, error) {
	// a platform no engine is built for has no helper to miss: the catalog says so of the device
	if !self.unbuilt() {
		if err := self.helperStands(); err != nil {
			return nil, err
		}
		if err := self.checkAnswer(ctx); err != nil {
			return nil, err
		}
	}
	device := self.capabilities.clone()
	if device == nil {
		var err error
		if device, err = inferEngineDeviceCapabilities(); err != nil {
			return nil, err
		}
		device.MemoryBytesPerSecond = self.memoryRate.bytesPerSecond()
	}
	if self.engine == nil || !self.engine.Gpu {
		device.Accelerators = slices.DeleteFunc(device.Accelerators, func(accelerator InferAccelerator) bool {
			return accelerator == InferAcceleratorGpu
		})
	}
	return device, nil
}

// Whether no engine is built for this device's platform, a computer that ur's release has no target for.
func (self *InferEngineProcess) unbuilt() bool {
	return !slices.Contains(inferDesktopPlatforms, self.platform) && !slices.Contains(inferPhonePlatforms, self.platform)
}

// Nil where the OS offers what confines a helper, and its program and the engine's files are at their place.
func (self *InferEngineProcess) helperStands() error {
	if err := self.confineAvailable(); err != nil {
		return err
	}
	for _, path := range slices.Concat([]string{self.helperPath}, self.confinement.LibraryPaths) {
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("%w, so this build runs no local model: %w", ErrInferEngineMissing, err)
		}
	}
	return nil
}

// See inferTriedEngine: Check, once a version of the program that runs here, and waits for its answer, which Capabilities
// then gives. A trial that went well is noted at TriedPath and not repeated; any other is made again by the next process.
func (self *InferEngineProcess) TryOnce(ctx context.Context) {
	if self.unbuilt() || self.helperStands() != nil {
		return
	}
	trial := func() chan struct{} {
		self.tryLock.Lock()
		defer self.tryLock.Unlock()
		if !self.tried {
			self.tried = true
			if !self.triedBefore() {
				self.Check()
				self.trial = self.lastCheck()
			}
		}
		return self.trial
	}()
	if trial == nil {
		return
	}
	select {
	case <-trial:
	case <-ctx.Done():
	}
}

// See inferTriedEngine.
func (self *InferEngineProcess) trials() uint64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.checks
}

// The last look's channel, nil where none was asked for.
func (self *InferEngineProcess) lastCheck() chan struct{} {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.checked
}

// What a trial that went well is noted as: this version, the program that starts the helper, since a sandbox is around
// one and not another, and the helper's size. Not its folder, which an AppImage has anew at each start.
func (self *InferEngineProcess) triedNote() (string, error) {
	helper, err := os.Stat(self.helperPath)
	if err != nil {
		return "", err
	}
	executable, err := os.Executable()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s %s %d\n", Version, filepath.Base(executable), helper.Size()), nil
}

// Whether a trial of this version went well before.
func (self *InferEngineProcess) triedBefore() bool {
	if self.triedPath == "" {
		return false
	}
	note, err := self.triedNote()
	if err != nil {
		return false
	}
	held, err := os.ReadFile(self.triedPath)
	return err == nil && string(held) == note
}

// Notes that a trial went well. One that can't be noted is made again by the next process.
func (self *InferEngineProcess) noteTried() {
	if self.triedPath == "" {
		return
	}
	note, err := self.triedNote()
	if err == nil {
		err = os.WriteFile(self.triedPath, []byte(note), 0o600)
	}
	if err != nil {
		self.log.Infof("[infer]the engine helper's trial is not noted: %s", err)
	}
}

// Looks, in the background, whether a helper starts here, confined, and answers. The kernel offering Landlock does not
// say it: a sandbox around the app may refuse another step, and a system may have no loader for the program. Capabilities
// refuses with its answer where that is no. An answer is kept while the daemon runs.
func (self *InferEngineProcess) Check() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.checkWithLock()
}

// Starts one more check of whether a local model runs here.
func (self *InferEngineProcess) checkWithLock() {
	if self.closed {
		return
	}
	checked := make(chan struct{})
	self.checked = checked
	self.checks += 1
	go func() {
		defer close(checked)
		err := self.check()
		if err != nil {
			self.log.Infof("[infer]no local model runs here: %s", err)
		}
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.checkErr = err
	}()
}

// What the last Check answered, once it has; nil where none was asked for. A look that did not get to an answer is
// taken again for the next caller.
func (self *InferEngineProcess) checkAnswer(ctx context.Context) error {
	checked := self.lastCheck()
	if checked == nil {
		return nil
	}
	select {
	case <-checked:
	default:
		waited := make(chan struct{})
		stopTimer := self.clock.AfterFunc(self.settings.EngineCheckWaitTimeout, func() { close(waited) })
		defer stopTimer()
		select {
		case <-checked:
		case <-waited:
			return errors.New("the engine helper has not answered yet")
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	err := self.checkErr
	// of the callers that waited for one look, the first takes the next
	if err != nil && self.checked == checked && !errors.Is(err, ErrInferEngineUnconfined) && !errors.Is(err, errInferEngineNotRunnable) {
		self.checkWithLock()
	}
	return err
}

// Starts a helper with no model, asks it what every helper answers, and ends it. Nil where Capabilities refuses before
// any helper would start.
func (self *InferEngineProcess) check() error {
	if self.unbuilt() || self.helperStands() != nil {
		return nil
	}
	// the helper is confined to the two, which the first download makes otherwise
	for _, directory := range []string{self.engineDirectory, self.modelDirectory} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return fmt.Errorf("the engine's directories: %w", err)
		}
	}
	helper, err := startInferEngineHelperProcess(self.childSpec(), self.settings, self.clock, self.log)
	if err != nil {
		return fmt.Errorf("%w: %s", errInferEngineNotRunnable, err)
	}
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.closed
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.checking = helper
	}()
	defer func() {
		helper.stop(self.settings.EngineStopTimeout)
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.checking == helper {
			self.checking = nil
		}
	}()
	if closed() {
		return errors.New("the engine process is closed")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopTimer := self.clock.AfterFunc(self.settings.EngineCheckTimeout, cancel)
	defer stopTimer()
	err = helper.call(ctx, inferEngineMethodCapabilities, struct{}{}, nil, nil)
	switch {
	case err == nil:
		self.noteTried()
		return nil
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("the engine helper did not answer within %s", self.settings.EngineCheckTimeout)
	case closed():
		return errors.New("the engine process is closed")
	case helper.ended():
		// it runs nothing where a step of its confinement fails
		return fmt.Errorf("%w: it ended at its start", ErrInferEngineUnconfined)
	}
	// it could not read the device, but it answered, so it is confined
	self.noteTried()
	return nil
}

// What runs one local model on this device: the backend, the model's file and the engine's files, how many engines of
// it the device has the memory for, and the memory those need of the device's.
type inferEnginePlan struct {
	backend               string
	instances             int
	memoryByteCount       int64
	deviceMemoryByteCount int64
	params                *inferEngineLoadParams
}

// The plan for call's model, or model_refused where its files are not on this device.
func (self *InferEngineProcess) plan(ctx context.Context, call *InferCall) (*inferEnginePlan, error) {
	device, err := self.Capabilities(ctx)
	if err != nil {
		return nil, newInferError(InferErrorEngineFailed, "this device's capabilities do not read: %s", err)
	}
	local := call.Entry.Local
	if local == nil {
		return nil, newInferError(InferErrorModelRefused, "no local model")
	}
	if len(self.libraries) == 0 {
		return nil, newInferError(InferErrorModelRefused, "this build has no engine for %s", device.Platform)
	}
	// the build for the backend's accelerator, else the one every accelerator loads (InferPull pulls the same)
	modelFile, accelerator, err := inferLocalModelFile(call.Entry, device)
	if err != nil {
		return nil, err
	}
	backend := string(accelerator)
	// that each is the file its pin names, the helper checks before it loads any
	params := &inferEngineLoadParams{Libraries: self.libraries, Dawn: self.dawn}
	// the model's whole file, which its pull alone marks whole and names by its SHA-256 (INFER-M11-11)
	if self.modelFiles == nil {
		return nil, newInferError(InferErrorModelRefused, "%s is not on this device yet: pull it first", modelFile.Name)
	}
	modelPath, err := self.modelFiles.WholePath(ctx, modelFile)
	if err != nil {
		if errors.Is(err, ErrInferModelNotWhole) {
			return nil, newInferError(InferErrorModelRefused, "%s is not on this device yet: pull it first", modelFile.Name)
		}
		return nil, newInferError(InferErrorEngineFailed, "the model's file does not read: %s", err)
	}
	params.Model = &inferEngineFile{Path: modelPath, Sha256: modelFile.Sha256}
	// a second engine only where the device holds the model twice over
	instances := 1
	for count := 2; count <= self.settings.EngineInstanceMaxCount; count += 1 {
		if device.holdsMemory(int64(count)*local.MinMemoryByteCount, self.settings) {
			instances = count
		}
	}
	params.Settings = newInferEngineLoadSettings(self.settings, backend, call.Entry.ContextWindow, instances)
	return &inferEnginePlan{
		backend: backend, instances: instances, params: params,
		memoryByteCount: int64(instances) * local.MinMemoryByteCount, deviceMemoryByteCount: device.MemoryByteCount,
	}, nil
}

// The daemon's opaque key for a call's conversation: a hash of its agent's id, else its run's, so the helper learns
// neither; a fresh one for a call with neither, which continues nothing.
func inferEngineConversationKey(request *InferRequest) string {
	hash := sha256.New()
	switch {
	case request.AgentId != nil:
		hash.Write([]byte("agent"))
		hash.Write(request.AgentId[:])
	case request.RunId != nil:
		hash.Write([]byte("run"))
		hash.Write(request.RunId[:])
	default:
		hash.Write([]byte(inferFreshToolCallId()))
	}
	return hex.EncodeToString(hash.Sum(nil)[:16])
}

// The loaded model's helper for plan, started and loading where none runs; it counts the caller as a user until done
// is called. Stops the least recently used idle helpers until the device has room for one more, within
// EngineProcessMaxCount and its memory, and refuses capacity where the helpers that run calls leave none. A model's
// helper is read only once its load has answered, which its loaded channel says. canceled where ctx ends before the
// load does, which goes on. loading is told where the caller waits for a load, nil for nobody.
func (self *InferEngineProcess) modelProcess(ctx context.Context, plan *inferEnginePlan, loading func()) (*inferEngineModelProcess, func(), error) {
	key := plan.params.Model.Path
	// a helper found ended is replaced once; one that ends again at once answers its error
	for attempt := 0; ; attempt += 1 {
		model, start, stops, err := func() (*inferEngineModelProcess, bool, []*inferEngineModelProcess, error) {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.closed {
				return nil, false, nil, newInferError(InferErrorEngineFailed, "the engine process is closed")
			}
			self.count += 1
			if model, ok := self.models[key]; ok {
				model.users += 1
				model.used = self.count
				return model, false, nil, nil
			}
			stops, err := self.makeRoom(plan)
			if err != nil {
				return nil, false, nil, err
			}
			model := &inferEngineModelProcess{
				share:  newInferEngineShare(plan.instances),
				loaded: make(chan struct{}),
				users:  1,
				used:   self.count,

				memoryByteCount: plan.memoryByteCount,
			}
			self.models[key] = model
			return model, true, stops, nil
		}()
		if err != nil {
			return nil, nil, err
		}
		for _, stop := range stops {
			stop.helper.stop(self.settings.EngineStopTimeout)
		}
		if start {
			go self.load(model, plan)
		}
		done := func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			model.users -= 1
			if model.users == 0 && 0 < self.settings.EngineIdleTimeout {
				used := model.used
				self.clock.AfterFunc(self.settings.EngineIdleTimeout, func() { self.endIdle(key, model, used) })
			}
		}
		select {
		case <-model.loaded:
		default:
			if loading != nil {
				loading()
			}
			select {
			case <-model.loaded:
			case <-ctx.Done():
				// it stays a user until the load has answered, so nothing reads the helper before
				go func() {
					<-model.loaded
					done()
				}()
				return nil, nil, newInferError(InferErrorCanceled, "the call's context ended")
			}
		}
		if model.loadErr == nil && !model.helper.ended() {
			return model, done, nil
		}
		done()
		// a helper that failed or ended leaves the map, so a later call starts another
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.models[key] == model {
				delete(self.models, key)
			}
		}()
		if model.loadErr != nil {
			return nil, nil, model.loadErr
		}
		if 0 < attempt {
			return nil, nil, newInferError(InferErrorEngineFailed, "the engine process ended")
		}
	}
}

// Ends the model's helper under key where no call has come to it since the use counted used.
func (self *InferEngineProcess) endIdle(key string, model *inferEngineModelProcess, used uint64) {
	idle := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.models[key] != model || model.users != 0 || model.used != used {
			return false
		}
		delete(self.models, key)
		return true
	}()
	if idle {
		model.helper.stop(self.settings.EngineStopTimeout)
	}
}

// Takes the idle helpers a load of plan needs gone out of the map, least recently used first, for the caller to stop: a
// helper past EngineProcessMaxCount, and one whose model the device's memory does not hold beside plan's. A model alone
// always has room, since the catalog refuses one the device's memory does not hold. Takes none and refuses capacity
// where the helpers that run calls leave no room. Called with stateLock held.
func (self *InferEngineProcess) makeRoom(plan *inferEnginePlan) ([]*inferEngineModelProcess, error) {
	keys := []string{}
	memoryByteCount := plan.memoryByteCount
	for key, model := range self.models {
		memoryByteCount += model.memoryByteCount
		// an idle helper's load has answered, since its loader stays a user until then
		if model.users == 0 {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a string, b string) int {
		return cmp.Compare(self.models[a].used, self.models[b].used)
	})
	count := 0
	for left := len(self.models); ; left -= 1 {
		full := self.settings.EngineProcessMaxCount <= left
		if !full && (left == 0 || memoryByteCount <= plan.deviceMemoryByteCount) {
			break
		}
		if count == len(keys) {
			if full {
				return nil, newInferError(InferErrorCapacity, "every engine process runs a call")
			}
			return nil, newInferError(InferErrorCapacity, "this device's memory does not hold the model beside the one that runs a call")
		}
		memoryByteCount -= self.models[keys[count]].memoryByteCount
		count += 1
	}
	stops := []*inferEngineModelProcess{}
	for _, key := range keys[:count] {
		stops = append(stops, self.models[key])
		delete(self.models, key)
	}
	return stops, nil
}

// Starts model's helper and loads plan's model in it, bounded by EngineLoadTimeout, then says the load answered.
func (self *InferEngineProcess) load(model *inferEngineModelProcess, plan *inferEnginePlan) {
	defer close(model.loaded)
	helper, err := startInferEngineHelperProcess(self.childSpec(), self.settings, self.clock, self.log)
	if err != nil {
		helper, model.loadErr = startInferEngineEndedHelper(err), err
	}
	// Close reads it before the load has answered
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		model.helper = helper
		return self.closed
	}()
	if model.loadErr != nil {
		return
	}
	if closed {
		helper.stop(self.settings.EngineStopTimeout)
		model.loadErr = newInferError(InferErrorEngineFailed, "the engine process is closed")
		return
	}
	result := &inferEngineLoadResult{}
	ctx, cancel := context.WithCancel(context.Background())
	stopTimer := self.clock.AfterFunc(self.settings.EngineLoadTimeout, cancel)
	err = helper.call(ctx, inferEngineMethodLoad, plan.params, nil, result)
	stopTimer()
	cancel()
	if err != nil {
		if errors.Is(err, context.Canceled) {
			err = newInferError(InferErrorEngineFailed, "the model did not load within %s", self.settings.EngineLoadTimeout)
		}
		helper.stop(self.settings.EngineStopTimeout)
		model.loadErr = err
		return
	}
	model.handle = result.Handle
}

// See InferLocalEngine: runs call on its model's helper, waiting in arrival order for one of its engines and sending
// start once it holds one.
func (self *InferEngineProcess) Generate(ctx context.Context, call *InferCall, emit InferEmit) error {
	plan, err := self.plan(ctx, call)
	if err != nil {
		return err
	}
	model, done, err := self.modelProcess(ctx, plan, call.Request.loading)
	if err != nil {
		return err
	}
	if err := model.share.acquire(ctx); err != nil {
		done()
		return err
	}
	// the call stops counting before the slot passes on, so the last of a model's calls leaves its helper idle
	release := func() {
		done()
		model.share.release()
	}
	request, runMark := inferEngineRequestOf(call.Request)
	params := &inferEngineGenerateParams{
		Handle:       model.handle,
		Conversation: inferEngineConversationKey(request),
		RunMark:      runMark,
		Messages:     request.Messages,
		Tools:        request.Tools,
		ToolChoice:   request.ToolChoice,
		Schema:       request.Schema,
		MaxOutput:    request.MaxOutput,
		Sampling:     request.Sampling,
		Effort:       call.Effort,
	}
	pending, err := model.helper.start(inferEngineMethodGenerate, params, emit)
	if err != nil {
		release()
		return err
	}
	select {
	case answer := <-pending.done:
		release()
		if answer.Error != nil {
			return answer.Error
		}
		return nil
	case <-ctx.Done():
	}
	// answered at once; the slot is freed once the helper has stopped the call, or ended
	model.helper.cancel(pending)
	go func() {
		defer release()
		select {
		case <-pending.done:
		case <-self.clock.After(self.settings.EngineCancelTimeout):
			model.helper.stop(self.settings.EngineStopTimeout)
			<-pending.done
		}
	}()
	return ctx.Err()
}

// Runs the helper's extension method on Call's own helper, which starts at the first call: params encoded as JSON, the
// result decoded into result where it is not nil. A built-in method is refused.
func (self *InferEngineProcess) Call(ctx context.Context, method string, params any, result any) error {
	if slices.Contains(inferEngineBuiltInMethods, method) {
		return fmt.Errorf("engine process: %s is the protocol's own", method)
	}
	helper, err := func() (*inferEngineHelperProcess, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, newInferError(InferErrorEngineFailed, "the engine process is closed")
		}
		if self.methods != nil && !self.methods.ended() {
			return self.methods, nil
		}
		helper, err := startInferEngineHelperProcess(self.childSpec(), self.settings, self.clock, self.log)
		if err != nil {
			return nil, err
		}
		self.methods = helper
		return helper, nil
	}()
	if err != nil {
		return err
	}
	return helper.call(ctx, method, params, nil, result)
}

// Ends every helper, one whose model still loads too: each is asked to exit and ended past EngineStopTimeout. Calls
// after it refuse.
func (self *InferEngineProcess) Close() {
	models, helpers := func() ([]*inferEngineModelProcess, []*inferEngineHelperProcess) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		models := []*inferEngineModelProcess{}
		for _, model := range self.models {
			models = append(models, model)
		}
		helpers := []*inferEngineHelperProcess{self.methods, self.checking}
		for _, model := range models {
			// one that still loads is ended too, which its load then answers
			helpers = append(helpers, model.helper)
		}
		self.models = map[string]*inferEngineModelProcess{}
		self.methods = nil
		return models, helpers
	}()
	for _, helper := range helpers {
		if helper != nil {
			helper.stop(self.settings.EngineStopTimeout)
		}
	}
	for _, model := range models {
		<-model.loaded
	}
}

// One request in flight on a helper.
type inferEnginePending struct {
	id uint64
	// a generate's events but its last; nil for a method
	onEvent func(event *InferEvent)
	// the last answer: a generate's end or error event as Error, a method's result or error; buffered
	done chan *inferEngineAnswer
}

// How every helper of this process is started: its executable, arguments and environment, in the engine's directory,
// confined to the two directories.
func (self *InferEngineProcess) childSpec() *inferEngineChildSpec {
	return &inferEngineChildSpec{
		Path:        self.helperPath,
		Args:        self.helperArgs,
		Env:         self.helperEnv,
		Directory:   self.engineDirectory,
		Confinement: self.confinement,
	}
}

// One running helper process and its protocol: a goroutine reads its answers and hands each to its request, never
// waiting on a reader, since a generate's events go to the router's InferEmit, which never blocks.
type inferEngineHelperProcess struct {
	child    *inferEngineChild
	writer   *inferEngineLineWriter
	stdin    io.Closer
	settings *InferSettings
	clock    Clock
	log      Logger
	// closed once the process has ended and every request was answered
	exited chan struct{}

	stateLock sync.Mutex
	nextId    uint64
	pending   map[uint64]*inferEnginePending
	// why the helper ended, once it has
	endErr error
}

// A helper that has already ended with err, standing in for one that failed to start or load, so a model's waiters
// see its error.
func startInferEngineEndedHelper(err error) *inferEngineHelperProcess {
	helper := &inferEngineHelperProcess{exited: make(chan struct{}), pending: map[uint64]*inferEnginePending{}, endErr: err}
	close(helper.exited)
	return helper
}

// Starts the helper as spec says (inferEngineStartChild: confined, with spec's environment alone and no descriptor but
// its stdio). Of its stderr only the size is kept, for the log: the engine could print what it was asked.
func startInferEngineHelperProcess(spec *inferEngineChildSpec, settings *InferSettings, clock Clock, log Logger) (*inferEngineHelperProcess, error) {
	stderr := &inferEngineStderrCount{}
	started := *spec
	started.Stderr = stderr
	child, err := inferEngineStartChild(&started)
	if err != nil {
		return nil, newInferError(InferErrorEngineFailed, "the engine helper does not start: %s", err)
	}
	helper := &inferEngineHelperProcess{
		child:    child,
		writer:   newInferEngineLineWriter(child.stdin, settings.EngineRequestMaxByteCount),
		stdin:    child.stdin,
		settings: settings,
		clock:    clock,
		log:      log,
		exited:   make(chan struct{}),
		pending:  map[uint64]*inferEnginePending{},
	}
	go func() {
		err := helper.read(child.stdout)
		// the process is ended for good, whatever ended the reading
		child.kill()
		waitErr := child.wait()
		if err == nil {
			err = waitErr
		}
		if err == nil {
			err = errors.New("the engine helper exited")
		}
		if log.V(1).Enabled() {
			log.Infof("[infer]the engine helper ended (%s) after %d bytes on its stderr", err, stderr.byteCount.Load())
		}
		helper.end(err)
	}()
	return helper, nil
}

// Reads answers until the output ends or breaks the protocol, handing each to its request.
func (self *inferEngineHelperProcess) read(stdout io.Reader) error {
	reader := bufio.NewReader(stdout)
	for {
		line, err := inferEngineReadLine(reader, self.settings.EngineAnswerMaxByteCount)
		if err != nil {
			return err
		}
		answer := &inferEngineAnswer{}
		if err := json.Unmarshal(line, answer); err != nil {
			return errors.New("an answer that is not one of the protocol's")
		}
		pending := func() *inferEnginePending {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			return self.pending[answer.Id]
		}()
		if pending == nil {
			// a straggler of a request already answered
			continue
		}
		last := answer.Event == nil
		if answer.Event != nil {
			switch answer.Event.Kind {
			case InferEventEnd:
				last = true
				answer = &inferEngineAnswer{Id: answer.Id}
			case InferEventError:
				last = true
				inferError := answer.Event.Error
				if inferError == nil {
					inferError = newInferError(InferErrorEngineFailed, "the engine failed")
				}
				answer = &inferEngineAnswer{Id: answer.Id, Error: inferError}
			default:
				if pending.onEvent != nil {
					pending.onEvent(answer.Event)
				}
			}
		}
		if last {
			self.finish(pending, answer)
		}
	}
}

// Answers pending with answer, once.
func (self *inferEngineHelperProcess) finish(pending *inferEnginePending, answer *inferEngineAnswer) {
	answered := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if _, ok := self.pending[pending.id]; !ok {
			return false
		}
		delete(self.pending, pending.id)
		return true
	}()
	if answered {
		pending.done <- answer
	}
}

// The helper ended with err: every request in flight answers engine_failed, and later ones refuse.
func (self *inferEngineHelperProcess) end(err error) {
	pendings := func() []*inferEnginePending {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.endErr = err
		pendings := []*inferEnginePending{}
		for _, pending := range self.pending {
			pendings = append(pendings, pending)
		}
		self.pending = map[uint64]*inferEnginePending{}
		return pendings
	}()
	for _, pending := range pendings {
		pending.done <- &inferEngineAnswer{Id: pending.id, Error: newInferError(InferErrorEngineFailed, "the engine process ended")}
	}
	close(self.exited)
}

// Whether the helper has ended.
func (self *inferEngineHelperProcess) ended() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.endErr != nil
}

// Sends a request of method with params, onEvent taking a generate's events but its last, and answers its pending
// request.
func (self *inferEngineHelperProcess) start(method string, params any, onEvent func(event *InferEvent)) (*inferEnginePending, error) {
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, newInferError(InferErrorEngineFailed, "the request does not encode")
	}
	pending, err := func() (*inferEnginePending, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.endErr != nil {
			return nil, newInferError(InferErrorEngineFailed, "the engine process ended")
		}
		self.nextId += 1
		pending := &inferEnginePending{id: self.nextId, onEvent: onEvent, done: make(chan *inferEngineAnswer, 1)}
		self.pending[pending.id] = pending
		return pending, nil
	}()
	if err != nil {
		return nil, err
	}
	err = self.writer.write(&inferEngineRequest{Id: pending.id, Method: method, Params: encoded})
	if errors.Is(err, errInferEngineLineTooLong) {
		// nothing of it was written, and the helper and its other calls go on
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			delete(self.pending, pending.id)
		}()
		return nil, newInferError(InferErrorContextLength, "the request does not fit the engine's protocol")
	}
	if err != nil {
		// a helper that takes no request is ended, which answers this one too
		self.stop(0)
		return pending, nil
	}
	return pending, nil
}

// Sends a request and waits for its answer, decoding a result into result where it is not nil. ctx's end answers at
// once, the request canceled where it is a generate's.
func (self *inferEngineHelperProcess) call(ctx context.Context, method string, params any, onEvent func(event *InferEvent), result any) error {
	pending, err := self.start(method, params, onEvent)
	if err != nil {
		return err
	}
	select {
	case answer := <-pending.done:
		if answer.Error != nil {
			return answer.Error
		}
		if result != nil && answer.Result != nil {
			if err := json.Unmarshal(answer.Result, result); err != nil {
				return newInferError(InferErrorEngineFailed, "the result does not decode")
			}
		}
		return nil
	case <-ctx.Done():
		self.cancel(pending)
		return ctx.Err()
	}
}

// Asks the helper to stop pending's call.
func (self *inferEngineHelperProcess) cancel(pending *inferEnginePending) {
	if _, err := self.start(inferEngineMethodCancel, &inferEngineCancelParams{Id: pending.id}, nil); err != nil && self.log.V(2).Enabled() {
		self.log.Infof("[infer]a cancel was not sent: %s", err)
	}
}

// Ends the helper: closes its input, which it exits at, and past timeout kills it; returns once it has ended.
func (self *inferEngineHelperProcess) stop(timeout time.Duration) {
	if self.child == nil {
		<-self.exited
		return
	}
	self.stdin.Close()
	select {
	case <-self.exited:
		return
	case <-self.clock.After(timeout):
	}
	self.child.kill()
	<-self.exited
}

// The size of what a helper wrote to its stderr, and none of the words.
type inferEngineStderrCount struct {
	byteCount atomic.Int64
}

// Takes every write whole, so the helper never blocks on its stderr.
func (self *inferEngineStderrCount) Write(data []byte) (int, error) {
	self.byteCount.Add(int64(len(data)))
	return len(data), nil
}

//go:build !ios_extension && !sidecar_http

// The check an app runs itself (DESIGN-COMPUTE §27.5's iOS, macOS and Android rows; SAFE-M13-04): the classify methods of
// the ur-engine helper (infer_engine_classify.go) in the app's own process, over the ONNX Runtime the app carries, as
// NewInferBundledHost runs the local models' engine. An app writes no classifier code: it carries the library, names it,
// and gives the host to its Sidecar (SetSafetyClassifierHost).
//
//   - The library is the one the app was signed with, and the model a file the release's store has matched to its pin
//     (SafetyModelStore); no path of a person's or a run's choosing comes here.
//   - The model's memory is given back once BundledIdleTimeout passes with nothing to score, and a phone's app does not
//     hold it for the day: the next text loads it again, by the same handle.
//   - Every refusal and fault is an error, which the core takes as unavailable: the decision asks. A fault inside the
//     library ends the app, as any library's does, so nothing but the core's own windows of ids reaches it.
//
// Safe for concurrent use: the classifications of a model run one at a time.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// The OrtApi version an app's library is asked for: 1.23's, the one the release pins for desktops too.
const safetyBundledApiVersion = 23

// What NewSafetyBundledHost builds on.
type SafetyBundledHostArgs struct {
	// ONNX Runtime's library: its path in the app, or on Android its bare name, which the app's own loader finds. Empty
	// where it is linked into the app.
	LibraryPath string
	// The address of OrtGetApiBase where the library is linked into the app, else 0.
	ApiBaseAddress uintptr
	// Nil for the defaults.
	Settings *SafetySettings
	// Nil for real time.
	Clock Clock
}

// An app's own check (see the file comment).
type safetyBundledHost struct {
	runtime  *inferEngineFile
	classify *inferEngineClassify
	settings *SafetySettings
	clock    Clock

	// loads, classifications and releases run one at a time
	workLock sync.Mutex
	models   map[int64]*safetyBundledModel
	next     int64
	// counts the classifications, so an idle timer set before the last one releases nothing
	generation uint64
	stopIdle   func() bool
}

// One model the core loaded: its file, and its session's handle, 0 while its memory is given back.
type safetyBundledModel struct {
	path    string
	session uint64
}

// The check over args' library, opened at the first model's load. Refused on a platform whose build has no binding.
func NewSafetyBundledHost(args *SafetyBundledHostArgs) (SidecarSafetyClassifierHost, error) {
	if args == nil {
		return nil, errors.New("an app's check needs its library")
	}
	open := safetyBundledOpen(args.ApiBaseAddress)
	if open == nil {
		return nil, errors.New("this platform's app carries no check of its own")
	}
	return newSafetyBundledHost(args, open)
}

// The check that opens its library through open.
func newSafetyBundledHost(args *SafetyBundledHostArgs, open func(path string) (*ortLibrary, error)) (*safetyBundledHost, error) {
	if (args.LibraryPath == "") == (args.ApiBaseAddress == 0) {
		return nil, errors.New("an app's check needs its library's path or its address")
	}
	// a bare name is the loader's to find, among the app's own libraries
	if filepath.IsAbs(args.LibraryPath) {
		if _, err := os.Stat(args.LibraryPath); err != nil {
			return nil, fmt.Errorf("the app's check library: %w", err)
		}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &safetyBundledHost{
		runtime:  &inferEngineFile{Path: args.LibraryPath},
		classify: newInferEngineClassify(open, settings),
		settings: settings,
		clock:    clockOrReal(args.Clock),
		models:   map[int64]*safetyBundledModel{},
	}, nil
}

// See SidecarSafetyClassifierHost.
func (self *safetyBundledHost) Load(modelPath string) (int64, error) {
	if modelPath == "" {
		return 0, errors.New("no model")
	}
	self.workLock.Lock()
	defer self.workLock.Unlock()
	model := &safetyBundledModel{path: modelPath}
	if err := self.openWithLock(model); err != nil {
		return 0, err
	}
	self.next += 1
	self.models[self.next] = model
	self.armIdleWithLock()
	return self.next, nil
}

// See SidecarSafetyClassifierHost.
func (self *safetyBundledHost) Classify(handle int64, idsJson string) (string, error) {
	self.workLock.Lock()
	defer self.workLock.Unlock()
	model := self.models[handle]
	if model == nil {
		return "", fmt.Errorf("no model of handle %d", handle)
	}
	defer self.armIdleWithLock()
	if err := self.openWithLock(model); err != nil {
		return "", err
	}
	return self.classify.scoreWindows(&inferEngineClassifyParams{Handle: model.session, Windows: json.RawMessage(idsJson)})
}

// See SidecarSafetyClassifierHost.
func (self *safetyBundledHost) Unload(handle int64) {
	self.workLock.Lock()
	defer self.workLock.Unlock()
	if model := self.models[handle]; model != nil {
		self.releaseWithLock(model)
		delete(self.models, handle)
	}
}

// Opens model's session where its memory is given back.
func (self *safetyBundledHost) openWithLock(model *safetyBundledModel) error {
	if model.session != 0 {
		return nil
	}
	session, err := self.classify.openModel(&inferEngineClassifyLoadParams{
		Runtime:            self.runtime,
		Model:              &inferEngineFile{Path: model.path},
		ApiVersion:         safetyBundledApiVersion,
		IntraOpThreadCount: self.settings.EngineIntraOpThreadCount,
	})
	if err != nil {
		return err
	}
	model.session = session
	return nil
}

// Gives model's memory back.
func (self *safetyBundledHost) releaseWithLock(model *safetyBundledModel) {
	if model.session != 0 {
		// it refuses only a handle it does not hold
		self.classify.releaseModel(model.session)
		model.session = 0
	}
}

// Sets the idle timer anew.
func (self *safetyBundledHost) armIdleWithLock() {
	if self.stopIdle != nil {
		self.stopIdle()
	}
	self.generation += 1
	generation := self.generation
	self.stopIdle = self.clock.AfterFunc(self.settings.BundledIdleTimeout, func() {
		// the clock may call on a goroutine that holds the lock
		go self.idle(generation)
	})
}

// Gives every model's memory back, where nothing was scored since the timer of generation was set.
func (self *safetyBundledHost) idle(generation uint64) {
	self.workLock.Lock()
	defer self.workLock.Unlock()
	if self.generation != generation {
		return
	}
	for _, model := range self.models {
		self.releaseWithLock(model)
	}
}

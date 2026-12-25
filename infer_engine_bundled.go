//go:build !ios_extension && !sidecar_http

// The engine an app carries (DESIGN-COMPUTE §6.5): the iPhone's, the Android app's and the macOS apps', which have no
// ur-engine beside them and may start no program of their own. It is the helper's own loop (infer_engine_helper.go) over
// LiteRT-LM's library in the app's bundle: the same messages, tools, defused control tokens and conversations, so an app
// writes no engine code, it carries the library and names it. On the iPhone and in the macOS apps it runs in the app's
// process. The Android app gives it one of its own (:model), since the VPN runs in the app's.
//
// What holds here and not in the helper:
//
//   - Nothing confines the engine but what confines the app: a fault in it ends the process it runs in, and what it
//     reaches, the app reaches. So it opens only the library the app was signed with and a model file whose every chunk the pull
//     checked against the release's pins (InferModelFiles.WholePath); no path of a person's or a run's choosing.
//   - It computes on the processor alone, until a GPU has been tried on a real device.
//   - One engine and one call at a time (§6.5's phone row), which inferHostEngine keeps.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
)

// What NewInferBundledHost builds on.
type InferBundledHostArgs struct {
	// LiteRT-LM's C library in the app's bundle: its path, or on Android its bare name, which the app's own loader finds.
	LibraryPath string
	// The device's memory, in bytes, as the platform reports it.
	MemoryByteCount int64
	// Nil for the defaults.
	Settings *InferSettings
}

// An app's own engine as a host. See the file comment. Safe for concurrent use.
type inferBundledHost struct {
	libraryPath  string
	capabilities string
	helper       *inferEngineHelper

	stateLock sync.Mutex
	// the call on each loaded model, by its handle
	handleCalls map[int64]*inferBundledCall
}

// One call: what stops it, and a channel closed once the engine is free of it.
type inferBundledCall struct {
	running *inferEngineRunning
	done    chan struct{}
}

// The engine in args' library, loaded at the first model's load. Refused on a platform whose build has no binding.
func NewInferBundledHost(args *InferBundledHostArgs) (SidecarLocalInferenceHost, error) {
	backend := newInferBundledBackend()
	if backend == nil {
		return nil, errors.New("this platform's app carries no engine of its own")
	}
	return newInferBundledHost(args, backend, runtime.GOOS+"/"+runtime.GOARCH)
}

// The engine that an app carries itself, once its library and the device's memory are known.
func newInferBundledHost(args *InferBundledHostArgs, backend inferEngineBackend, platform string) (*inferBundledHost, error) {
	if args == nil || args.LibraryPath == "" || args.MemoryByteCount <= 0 {
		return nil, errors.New("an app's engine needs its library and the device's memory")
	}
	// a bare name is the loader's to find, among the app's own libraries
	if filepath.IsAbs(args.LibraryPath) {
		if _, err := os.Stat(args.LibraryPath); err != nil {
			return nil, fmt.Errorf("%w: the app's engine library: %w", ErrInferEngineMissing, err)
		}
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultInferSettings()
	}
	class := InferDeviceClassDesktop
	if slices.Contains(inferPhonePlatforms, platform) {
		class = InferDeviceClassPhone
	}
	capabilities, err := json.Marshal(&inferHostCapabilities{InferDeviceCapabilities: InferDeviceCapabilities{
		Platform:        platform,
		Class:           class,
		MemoryByteCount: args.MemoryByteCount,
		UnifiedMemory:   platform == "darwin/arm64" || platform == "ios/arm64",
		Accelerators:    []InferAccelerator{InferAcceleratorCpu},
	}})
	if err != nil {
		return nil, err
	}
	return &inferBundledHost{
		libraryPath:  args.LibraryPath,
		capabilities: string(capabilities),
		helper: &inferEngineHelper{
			ctx:      context.Background(),
			backend:  backend,
			settings: settings,
			pools:    map[uint64]*inferEnginePool{},
			running:  map[uint64]*inferEngineRunning{},
		},
		handleCalls: map[int64]*inferBundledCall{},
	}, nil
}

// See SidecarLocalInferenceHost.
func (self *inferBundledHost) Capabilities() string {
	return self.capabilities
}

// See SidecarLocalInferenceHost: the whole file the pull vouches for, on one engine.
func (self *inferBundledHost) Load(modelPath string, settingsJson string) (int64, error) {
	loadSettings := &inferHostLoadSettings{}
	if err := json.Unmarshal([]byte(settingsJson), loadSettings); err != nil || modelPath == "" {
		return 0, newInferError(InferErrorEngineFailed, "load's settings do not read")
	}
	handle, err := self.helper.open(&inferEngineLoadParams{
		Libraries: []*inferEngineFile{{Path: self.libraryPath}},
		Model:     &inferEngineFile{Path: modelPath},
		Settings: &inferEngineLoadSettings{
			Backend:       loadSettings.Backend,
			MaxTokenCount: loadSettings.MaxTokenCount,
			InstanceCount: 1,
		},
	})
	return int64(handle), err
}

// See SidecarLocalInferenceHost: returns once the call has ended.
func (self *inferBundledHost) Generate(handle int64, requestJson string, listener SidecarLocalInferenceListener) error {
	params := &inferEngineGenerateParams{}
	if err := json.Unmarshal([]byte(requestJson), params); err != nil {
		return newInferError(InferErrorEngineFailed, "generate's request does not read")
	}
	params.Handle = uint64(handle)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	call := &inferBundledCall{running: &inferEngineRunning{cancel: cancel}, done: make(chan struct{})}
	begun := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.handleCalls[handle] != nil {
			return false
		}
		self.handleCalls[handle] = call
		return true
	}()
	if !begun {
		return newInferError(InferErrorCapacity, "the model runs a call")
	}
	// the last event frees the model for the next call, so the call is over before it is told
	var last *InferEvent
	self.helper.stream(ctx, params, call.running, func(event *InferEvent) {
		switch event.Kind {
		case InferEventStart:
			// the core has said so already, as it took the engine
		case InferEventEnd, InferEventError:
			last = event
		default:
			inferBundledTell(listener, event)
		}
	})
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.handleCalls, handle)
	}()
	close(call.done)
	inferBundledTell(listener, last)
	return nil
}

// Gives listener event as JSON.
func inferBundledTell(listener SidecarLocalInferenceListener, event *InferEvent) {
	encoded, err := json.Marshal(event)
	if err != nil {
		encoded, _ = json.Marshal(&InferEvent{Kind: InferEventError, Error: newInferError(InferErrorEngineFailed, "an event does not encode")})
	}
	listener.OnEvent(string(encoded))
}

// The call on handle, nil for none.
func (self *inferBundledHost) call(handle int64) *inferBundledCall {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.handleCalls[handle]
}

// See SidecarLocalInferenceHost.
func (self *inferBundledHost) Cancel(handle int64) {
	if call := self.call(handle); call != nil {
		call.running.stop()
	}
}

// See SidecarLocalInferenceHost: at once where no call runs on the model, else once the call it stops has let it go,
// since the engine's memory is not freed under a call.
func (self *inferBundledHost) Unload(handle int64) {
	call := self.call(handle)
	if call == nil {
		self.helper.free(uint64(handle))
		return
	}
	call.running.stop()
	go func() {
		<-call.done
		self.helper.free(uint64(handle))
	}()
}

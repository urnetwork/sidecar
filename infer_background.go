//go:build !ios_extension && !sidecar_http

// Phones in the background (DESIGN-COMPUTE §6.5; INFER-M11-06): an app's Harness runs only while the app does (§20.7),
// so when the app leaves the foreground the router starts no new model call, and a call in flight finishes within the
// time the OS grants (iOS: a background task, about 30 seconds; Android: a short foreground service, about 3 minutes;
// InferSettings' BackgroundIosGrant and BackgroundAndroidGrant), else it is cancelled:
//
//   - a local call on the GPU on iOS at once, since iOS gives a background app no GPU;
//   - a remote call by closing its stream, its path's context ended, the broker then cancelling the provider's call on
//     the TEE path, and a closed stream billed as its provider bills it (§6.6);
//   - any other once the grant runs out.
//
// The Harness journals each item already complete and pauses at that item boundary with stop reason backgrounded
// (HARN): a refused call is canceled with reason backgrounded, which it reads as that. Foreground lets calls start
// again; a call the grant cancelled is the Harness's to retry, with nothing lost or done twice.
//
// The apps tell only of the part that a phone can't do without, through Sidecar.SetForeground: a local call and a local
// model's memory. A call on this device's own model ends BackgroundLocalGrant after the app left, canceled with reason
// backgrounded, whatever the grant above, and its engine then frees the model. It costs nothing to make again. A remote
// call runs on for as long as the OS lets the app, since it may be paid; the Harness and a tuning start no other.
//
// The router tracks every dispatched call for this, under the background's own lock, which no engine or path call holds.

package sidecar

import (
	"context"
	"strings"
	"sync"
	"time"
)

// canceled's reason while the app is in the background: no new model call starts.
const InferCanceledReasonBackgrounded = "backgrounded"

// What an app's lifecycle tells the router (§6.5): the concrete router implements it, beside InferRouter, and the
// Sidecar's InferBackground and InferForeground reach it.
type InferRouterLifecycle interface {
	// The app left the foreground with grant of the OS's time to finish, or, where it is not positive, the settings'
	// grant for this device's platform: no new call starts, and calls in flight are cancelled as the file comment says.
	Background(grant time.Duration)
	// The app is in the foreground again: calls start again.
	Foreground()
}

// One dispatched call, as the background sees it.
type inferBackgroundCall struct {
	cancel context.CancelFunc
	// a call on this device's own model, and whether its engine runs it on the GPU
	local bool
	gpu   bool

	// under the background's lock: the app's leaving ended it
	left bool
}

// The router's calls in flight and whether the app is in the background. Safe for concurrent use.
type inferBackground struct {
	settings *InferSettings
	clock    Clock

	stateLock    sync.Mutex
	calls        map[*inferBackgroundCall]bool
	backgrounded bool
	// counts each Background and Foreground, so a grant's end acts only on the background that set it
	generation uint64
	// stops the grant's wait
	stopGrant func() bool

	// frees the local models that no call holds, nil for none; set once, before any call
	freeLocal func()
	// the app left, and its local grant ran out: no local call runs and no local model stays loaded
	localLeft bool
	// as generation and stopGrant, for the local grant
	localGeneration uint64
	stopLocalGrant  func() bool
}

// A background over settings, on clock.
func newInferBackground(settings *InferSettings, clock Clock) *inferBackground {
	return &inferBackground{settings: settings, clock: clockOrReal(clock), calls: map[*inferBackgroundCall]bool{}}
}

// canceled, reason backgrounded, for a call named name while the app is in the background; nil in the foreground.
func (self *inferBackground) refusal(name string) *InferError {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.backgrounded {
		return nil
	}
	return &InferError{
		Code:    InferErrorCanceled,
		Model:   name,
		Reason:  InferCanceledReasonBackgrounded,
		Message: "the app is in the background: no model call starts until it is in the foreground again",
	}
}

// Tracks a dispatched call until done is called; one dispatched as the app left the foreground is cancelled at once.
func (self *inferBackground) track(call *inferBackgroundCall) (done func()) {
	backgrounded := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls[call] = true
		call.left = call.local && self.localLeft
		return self.backgrounded || call.left
	}()
	if backgrounded {
		call.cancel()
	}
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.calls, call)
	}
}

// The grant settings give platform: iOS's, Android's, and iOS's, the shorter, where the device is not known.
func (self *inferBackground) settingsGrant(platform string) time.Duration {
	if strings.HasPrefix(platform, "android/") {
		return self.settings.BackgroundAndroidGrant
	}
	return self.settings.BackgroundIosGrant
}

// See InferRouterLifecycle, platform the router's device's ("" where none is known).
func (self *inferBackground) background(grant time.Duration, platform string) {
	if grant <= 0 {
		grant = self.settingsGrant(platform)
	}
	// iOS gives a background app no GPU
	noGpu := platform == "ios/arm64"
	now := []*inferBackgroundCall{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.stopGrant != nil {
			self.stopGrant()
		}
		self.backgrounded = true
		self.generation += 1
		generation := self.generation
		for call := range self.calls {
			if noGpu && call.gpu {
				now = append(now, call)
			}
		}
		self.stopGrant = self.clock.AfterFunc(grant, func() {
			self.grantEnded(generation)
		})
	}()
	for _, call := range now {
		call.cancel()
	}
}

// The grant of background generation ran out: every call still in flight is cancelled, if the app is still in that
// background.
func (self *inferBackground) grantEnded(generation uint64) {
	calls := func() []*inferBackgroundCall {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if !self.backgrounded || self.generation != generation {
			return nil
		}
		calls := []*inferBackgroundCall{}
		for call := range self.calls {
			calls = append(calls, call)
		}
		return calls
	}()
	testHookBarrier("infer.background.grant.end", "")
	for _, call := range calls {
		call.cancel()
	}
}

// See InferRouterLifecycle.
func (self *inferBackground) foreground() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopGrant != nil {
		self.stopGrant()
		self.stopGrant = nil
	}
	self.backgrounded = false
	self.generation += 1
}

// err as the call named name ends with it: canceled with reason backgrounded where the app's leaving ended the call.
func (self *inferBackground) errorOf(call *inferBackgroundCall, name string, err error) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err == nil || !call.left {
		return err
	}
	return &InferError{
		Code:    InferErrorCanceled,
		Model:   name,
		Reason:  InferCanceledReasonBackgrounded,
		Message: "the app left the foreground: its own model answers once it is back",
	}
}

// Whether the app is away for longer than its local grant, so that a local model is freed as soon as no call holds it.
func (self *inferBackground) localAway() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.localLeft
}

// The app left the foreground: once BackgroundLocalGrant has passed, its local calls end and its local models are freed.
func (self *inferBackground) leaveLocal() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopLocalGrant != nil || self.localLeft {
		// told twice
		return
	}
	self.localGeneration += 1
	generation := self.localGeneration
	// the clock may call on this goroutine, which holds the lock
	self.stopLocalGrant = self.clock.AfterFunc(max(self.settings.BackgroundLocalGrant, 0), func() {
		go self.localGrantEnded(generation)
	})
}

// The local grant of generation ran out, if the app is still away since then.
func (self *inferBackground) localGrantEnded(generation uint64) {
	calls, ended := func() ([]*inferBackgroundCall, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.stopLocalGrant == nil || self.localGeneration != generation {
			return nil, false
		}
		self.stopLocalGrant = nil
		self.localLeft = true
		calls := []*inferBackgroundCall{}
		for call := range self.calls {
			if call.local {
				call.left = true
				calls = append(calls, call)
			}
		}
		return calls, true
	}()
	if !ended {
		return
	}
	for _, call := range calls {
		call.cancel()
	}
	if self.freeLocal != nil {
		// a model that a call still holds goes as the call ends
		self.freeLocal()
	}
}

// The app is in the foreground again: local calls start, and a loaded model stays.
func (self *inferBackground) returnLocal() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stopLocalGrant != nil {
		self.stopLocalGrant()
		self.stopLocalGrant = nil
	}
	self.localLeft = false
	self.localGeneration += 1
}

// Frees the local engine's models that no call holds, where the engine is the app's own (inferHostEngine).
func (self *inferRouter) freeLocal() {
	if engine, ok := self.engine().(interface{ freeIdle() }); ok {
		engine.freeIdle()
	}
}

// See InferRouterLifecycle: the grant, and the device the router's local view was judged for.
func (self *inferRouter) Background(grant time.Duration) {
	platform := ""
	if device := self.local(context.Background()).Device(); device != nil {
		platform = device.Platform
	}
	self.background.background(grant, platform)
}

// See InferRouterLifecycle.
func (self *inferRouter) Foreground() {
	self.background.foreground()
}

// Whether call, a local one, runs on the GPU on this router's device: the engine's choice (inferLocalModelFile).
func (self *inferRouter) onGpu(ctx context.Context, call *InferCall) bool {
	if call.Entry.Kind != InferCatalogKindLocal {
		return false
	}
	device := self.local(ctx).Device()
	if device == nil {
		return false
	}
	_, backend, err := inferLocalModelFile(call.Entry, device)
	return err == nil && backend == InferAcceleratorGpu
}

// The app left the foreground (§6.5): this Sidecar's router starts no new model call, and cancels the ones in flight as
// grant, or the settings' grant for the device where it is not positive, runs out; a local GPU call on iOS at once.
func (self *Sidecar) InferBackground(grant time.Duration) error {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return err
	}
	infer.router.Background(grant)
	return nil
}

// The app is in the foreground again: this Sidecar's router starts calls again.
func (self *Sidecar) InferForeground() error {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return err
	}
	infer.router.Foreground()
	return nil
}

// Lets the Sidecar tell the engine when its app comes to the foreground.
func init() {
	sidecarInferForeground = (*Sidecar).inferForeground
}

// The hook of Sidecar.SetForeground on an app that runs only in front, a phone's. One that left has BackgroundLocalGrant
// until its calls on this device's own models end, for the Harness to make again on the way back, and the models are
// freed. Remote calls run on.
func (self *Sidecar) inferForeground(on bool) {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		// a role without models
		return
	}
	if on {
		infer.router.background.returnLocal()
	} else {
		infer.router.background.leaveLocal()
	}
}

// Lets this device's own models run while the app works on after its person left it, until the answer is called: where the OS
// gives such an app what they run on.
func (self *Sidecar) InferLocalWorksOn() (end func()) {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return func() {}
	}
	infer.router.background.returnLocal()
	return func() {
		if !self.appInFront() {
			infer.router.background.leaveLocal()
		}
	}
}

// The device is short of memory: this device's own models that no call holds are freed now. The next call loads its
// model again.
func (self *Sidecar) InferLocalFree() error {
	infer, err := sidecarComputeComponent[sidecarInfer](self, computeInferComponentName)
	if err != nil {
		return err
	}
	infer.router.freeLocal()
	return nil
}

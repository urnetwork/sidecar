//go:build !ios_extension && !sidecar_http

// The app's classifier as the core's runtime (DESIGN-COMPUTE §27.5's iOS, macOS and Android rows, §15.3; SAFE-M13-04):
// safetyHostScorer turns the SidecarSafetyClassifierHost an app implements (infer_host.go), the reduced ONNX Runtime it
// embeds, into the SafetyScorer the core scores with, JSON text in and out, and Sidecar.SetSafetyClassifierHost, which
// the sdk's setter calls through its adapter (sdk/sidecar_compute_host_safety.go; CONTRACTS C-39), makes it this
// Sidecar's runtime. The same scoring then runs on the app's runtime as on a desktop's engine helper: the tokenizer,
// the views and the windows are the core's own Go code, so the host is given windows of token ids and answers two
// logits a window, and holds no text logic. The manifest chooses the model by the device's class, the 22M on phones
// and the 86M on Macs (safety_manifest.go).
//
//   - Windows go in calls of at most SafetySettings.EngineWindowMaxCount, each checked first (safetyCheckWindows).
//   - A load past EngineLoadTimeout and a call past DecisionTimeout answer unavailable, never an allow; the host's call
//     runs on, and a model it loads after its load was given up is unloaded as it lands.
//   - Every refusal, error or answer that does not parse is unavailable: the decision asks (§27.5's falling back).
//
// The host runs in the app's process alone, never in its VPN component (owner decision 197). Its methods are called
// from any goroutine, never under a lock of the core's.

package sidecar

import (
	"context"
	"errors"
)

// The app's classifier as a SafetyScorer (see the file comment).
type safetyHostScorer struct {
	host     SidecarSafetyClassifierHost
	settings *SafetySettings
	clock    Clock
}

// The scorer over host.
func newSafetyHostScorer(host SidecarSafetyClassifierHost, settings *SafetySettings, clock Clock) *safetyHostScorer {
	if settings == nil {
		settings = DefaultSafetySettings()
	}
	return &safetyHostScorer{host: host, settings: settings, clock: clockOrReal(clock)}
}

// See SafetyScorer: the host's load, unavailable past EngineLoadTimeout or ctx's end.
func (self *safetyHostScorer) Load(ctx context.Context, modelPath string) (int64, error) {
	type loaded struct {
		handle int64
		err    error
	}
	result := make(chan loaded)
	gaveUp := make(chan struct{})
	go func() {
		handle, err := self.host.Load(modelPath)
		select {
		case result <- loaded{handle: handle, err: err}:
		case <-gaveUp:
			// no one takes the handle now, so the model goes as it lands
			if err == nil {
				self.host.Unload(handle)
			}
		}
	}()
	select {
	case answer := <-result:
		if answer.err != nil {
			return 0, safetyUnavailable("the app's classifier did not load: %s", answer.err)
		}
		return answer.handle, nil
	case <-self.clock.After(self.settings.EngineLoadTimeout):
		close(gaveUp)
		return 0, safetyUnavailable("the app's classifier did not load in %s", self.settings.EngineLoadTimeout)
	case <-ctx.Done():
		close(gaveUp)
		return 0, safetyUnavailable("the app's classifier load was cancelled")
	}
}

// See SafetyScorer: windows in calls of at most EngineWindowMaxCount, each unavailable past DecisionTimeout.
func (self *safetyHostScorer) Classify(ctx context.Context, handle int64, windows [][]int64) ([]SafetyLogits, error) {
	if len(windows) == 0 {
		return nil, safetyUnavailable("no windows to score")
	}
	logits := make([]SafetyLogits, 0, len(windows))
	for start := 0; start < len(windows); start += self.settings.EngineWindowMaxCount {
		batch := windows[start:min(start+self.settings.EngineWindowMaxCount, len(windows))]
		batchLogits, err := self.classify(ctx, handle, batch)
		if err != nil {
			return nil, err
		}
		logits = append(logits, batchLogits...)
	}
	return logits, nil
}

// One call of the host's.
func (self *safetyHostScorer) classify(ctx context.Context, handle int64, batch [][]int64) ([]SafetyLogits, error) {
	if err := safetyCheckWindows(batch, self.settings); err != nil {
		return nil, err
	}
	idsJson, err := safetyWindowsJson(batch)
	if err != nil {
		return nil, err
	}
	var logitsJson string
	var refused error
	// closed after both are written, so a call given up ends when the host returns and touches nothing read here
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		logitsJson, refused = self.host.Classify(handle, idsJson)
	}()
	switch err := WaitRegistered(ctx, self.clock, safetyDecisionWait(self.clock, self.settings.DecisionTimeout), answered, nil); {
	case errors.Is(err, ErrHarnessWaitDeadline):
		return nil, safetyUnavailable("the app's classifier did not answer in %s", self.settings.DecisionTimeout)
	case err != nil:
		return nil, safetyUnavailable("the app's classifier call was cancelled")
	case refused != nil:
		return nil, safetyUnavailable("the app's classifier refused: %s", refused)
	}
	return parseSafetyLogitsJson([]byte(logitsJson), len(batch))
}

// See SafetyScorer.
func (self *safetyHostScorer) Unload(handle int64) {
	self.host.Unload(handle)
}

// Makes the app's host this Sidecar's classifier runtime (§27.5): its scores then come from the reduced ONNX Runtime
// the app embeds, its model and vocabulary fetched into the app's state directory by the release's pins
// (SafetyModelStore), the device's class read from the app's local engine. nil takes it away, and every decision asks,
// unavailable. The host set before is let go: its model unloaded. The sdk's SetSafetyClassifierHost calls this through
// its adapter (C-39).
func (self *Sidecar) SetSafetyClassifierHost(host SidecarSafetyClassifierHost) error {
	component, err := self.Safety()
	if err != nil {
		return err
	}
	if host == nil {
		return component.SetRuntime(nil, nil)
	}
	store, err := component.appModelStore()
	if err != nil {
		// no files to load from: the runtime is kept, and each decision asks until a store can be made
		component.SetRuntime(newSafetyHostScorer(host, component.settings, self.clock), nil)
		return err
	}
	return component.SetRuntime(newSafetyHostScorer(host, component.settings, self.clock), store)
}

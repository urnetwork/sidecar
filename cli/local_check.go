package cli

import (
	"context"

	"github.com/urnetwork/sidecar"
)

// The instance's check of what a run read (DESIGN-COMPUTE §27.5's desktop and enclave rows): the classifier in ur-engine,
// a helper of its own beside the local models' ones and confined as they are, over files the instance keeps once for
// every network it hosts. In an enclave this is the enclave's daemon, outside the agents' container. Whether a network's
// device may decide by it is the network's own to say (SafetyComponent); one that may not, a tagged or cloud sidecar or a
// read-only device, never brings its files.
type urLocalCheck struct {
	store  *sidecar.SafetyModelStore
	scorer *sidecar.SafetyEngineScorer
}

// The check over the instance's folders, or nil, logged, where it does not build: every decision then asks.
func startUrLocalCheck(stateDirectory string, settings *sidecar.SidecarSettings, inferSettings *sidecar.InferSettings, daemon *sidecar.Daemon, local *urLocalInference, log sidecar.Logger) *urLocalCheck {
	files := sidecar.InferDesktopLocalDirectory(stateDirectory)
	store, err := sidecar.NewSafetyModelStore(&sidecar.SafetyModelStoreArgs{
		Device: func(ctx context.Context) (*sidecar.InferDeviceCapabilities, error) {
			return local.engine.Capabilities(ctx)
		},
		ModelDirectory:  sidecar.InferModelDirectory(files),
		EngineDirectory: sidecar.InferEngineDirectory(files),
		ApiUrl:          settings.ApiUrl,
		Transport:       &urDaemonTransport{daemon: daemon, of: (*sidecar.Sidecar).InferDownloadTransport},
		Settings:        settings.Safety,
		InferSettings:   inferSettings,
		Clock:           settings.Clock,
		Log:             log,
	})
	if err != nil {
		log.Warningf("[ur]no check of what a run read here: %s", err)
		return nil
	}
	scorer, err := sidecar.NewSafetyEngineScorer(&sidecar.SafetyEngineScorerArgs{
		NewProcess: func() (sidecar.SafetyEngineProcess, error) {
			return sidecar.NewInferEngineProcess(&sidecar.InferEngineProcessArgs{
				HelperPath:      urHelperPath("ur-engine"),
				EngineDirectory: sidecar.InferEngineDirectory(files),
				ModelDirectory:  sidecar.InferModelDirectory(files),
				StateDirectory:  stateDirectory,
				Settings:        inferSettings,
				Clock:           settings.Clock,
				Log:             log,
			})
		},
		Files:    store,
		Settings: settings.Safety,
		Clock:    settings.Clock,
		Log:      log,
	})
	if err != nil {
		log.Warningf("[ur]no check of what a run read here: %s", err)
		return nil
	}
	return &urLocalCheck{store: store, scorer: scorer}
}

// Makes the instance's check running's.
func (self *urLocalCheck) attach(running *sidecar.Sidecar, log sidecar.Logger) {
	if self == nil {
		return
	}
	component, err := running.Safety()
	if err == nil {
		err = component.SetRuntime(self.scorer, self.store)
	}
	if err != nil {
		log.Warningf("[ur]a network checks nothing itself: %s", err)
	}
}

// Ends the check's helper.
func (self *urLocalCheck) close() {
	if self != nil {
		self.scorer.Close()
	}
}

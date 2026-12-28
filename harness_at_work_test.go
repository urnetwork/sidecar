//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"testing"
)

// A phone's host on which this device's own models run in front alone.
type harnessTestModelHost struct {
	harnessTestHost
	ownModelsRun bool
}

func (self *harnessTestModelHost) OwnModelsRun() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ownModelsRun
}

func (self *harnessTestModelHost) setOwnModelsRun(run bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ownModelsRun = run
}

// While the app works on after its person left it, a session on a model of the phone's own pauses where the OS gives that model
// nothing, and another one goes on. A paused one is not at work and hasn't ended.
func TestHarnessSessionsAtWorkAfterThePersonLeft(t *testing.T) {
	// a model of the phone's own beside another provider's
	manifest := testInferManifest()
	manifest.Models[0].Measured, manifest.Models[0].HarnessStrength = true, HarnessStrengthStrong
	router := newHarnessScriptedRouter(t)
	catalog, err := testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false)).Join(router.catalog.Entries())
	if err != nil {
		t.Fatal(err)
	}
	router.catalog = catalog
	world := newHarnessTestWorld(t, router, nil, nil)
	host := &harnessTestModelHost{harnessTestHost: harnessTestHost{directory: t.TempDir(), mobile: true, foreground: true}}
	world.harness.SetHost(host)
	await := func(what string, want HarnessSessionsAtWork) {
		t.Helper()
		for {
			atWork, changed := world.harness.SessionsAtWork()
			atWork.StepCount = 0
			if atWork == want {
				return
			}
			select {
			case <-changed:
			case <-t.Context().Done():
				t.Fatalf("%s: %+v, want %+v", what, atWork, want)
			}
		}
	}
	await("before the first", HarnessSessionsAtWork{})

	own := world.agent(t, &HarnessAgentSpec{Name: "own", Model: "local-gemma-4-e2b-off"}).(*harnessAgent)
	log := harnessCollect(t, own)
	if err := own.Prompt(t.Context(), "work", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, own, log, HarnessStopBackgrounded)
	await("on the phone's own model", HarnessSessionsAtWork{})

	other := world.agent(t, &HarnessAgentSpec{Name: "other"}).(*harnessAgent)
	otherLog := harnessCollect(t, other)
	router.script(harnessTextCall("done"))
	if err := other.Prompt(t.Context(), "work", nil); err != nil {
		t.Fatal(err)
	}
	waitHarnessTurnStop(t, other, otherLog, HarnessStopEnded)
	await("on another model", HarnessSessionsAtWork{EndedCount: 1})
	// another change of the host leaves the first one paused
	world.harness.HostForegroundChanged(context.Background())
	if own.Running() {
		t.Fatal("the phone's own model runs with the app away")
	}

	router.script(harnessTextCall("done"))
	host.setOwnModelsRun(true)
	world.harness.HostForegroundChanged(context.Background())
	waitHarnessTurnStop(t, own, log, HarnessStopEnded)
	await("with the app back", HarnessSessionsAtWork{EndedCount: 2})
}

func TestHarnessOwnModel(t *testing.T) {
	if !harnessOwnModel("local-test") || harnessOwnModel("openai-gpt") || harnessOwnModel("") {
		t.Fatal("which model is the device's own")
	}
}

//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// What an agents' enclave asks its sponsor's vault for at each step of a run (models_egress_enclave.go).

import (
	"path"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// An enclave that runs a program reads its sponsor's settings before and after each step. While nobody changes them, a
// read lists the enclaves, opens this one's own file once, and learns that the Harness file is the one it has: it fetches
// neither that file again nor its own twice. What the sponsor changes is what the very next read says.
func TestModelEnclaveConfigQuietReadFetchesOnlyItsOwnFile(t *testing.T) {
	ctx := t.Context()
	world := newTestEnclaveSponsorWorld(t)
	core, incarnationId := world.core, world.incarnation.sidecarId
	components := newSidecarComputeComponents(core, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchEnclaveComponentName, func(*Sidecar) (*fetchEnclaveComponent, error) {
			return &fetchEnclaveComponent{installed: &testFetchEnclaveEgress{}}, nil
		}, nil),
	})
	core.compute.Store(components)
	t.Cleanup(components.close)
	// each file of a person's vault has a key slot of its own, and the client's memory holds no file with one
	world.evs.settings.ReadShareByteCount = 0
	requests, contents := 0, 0
	world.vault.beforeRead = func(read *protocol.EvsReadRequest) {
		requests++
		// a file's content is asked for by its version, and which version is the newest by none
		for _, path := range read.GetPaths() {
			if path.GetVersion() != 0 {
				contents++
			}
		}
	}

	running := world.file.Incarnations[0]
	running.Step, running.SidecarId = EnclaveStepRunning, &incarnationId
	settingsPath := EnclaveSettingsPath(world.file.EnclaveId)
	pushFile := func(changes ...*evsTestChange) {
		t.Helper()
		data, err := MarshalEnclaveSettingsFile(world.file, core.settings.Enclave)
		if err != nil {
			t.Fatal(err)
		}
		world.vault.push(append(changes, &evsTestChange{path: settingsPath, content: data, segment: true})...)
	}
	pushModel := func(model string, changes ...*evsTestChange) {
		t.Helper()
		world.vault.push(append(changes, &evsTestChange{path: MemberHarnessConfigPath, content: []byte(`{"version":1,"models":{"default":"` + model + `"}}`), segment: true})...)
	}
	read := func(want string) (int, int) {
		t.Helper()
		requestsBefore, contentsBefore := requests, contents
		config, err := core.modelEnclaveConfig(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if model, _ := config.Key("models", "default"); string(model) != `"`+want+`"` {
			t.Fatalf("the sponsor's model reads as %s, want %s", model, want)
		}
		return requests - requestsBefore, contents - contentsBefore
	}
	quiet := func(want string, first int) {
		t.Helper()
		for range 5 {
			if asked, fetched := read(want); fetched != 1 || first <= asked {
				t.Errorf("a read of settings nobody changed took %d requests, %d of them for a file's content; want fewer than the first read's %d, and 1", asked, fetched, first)
			}
		}
	}

	pushFile(&evsTestChange{path: path.Dir(settingsPath), children: []string{path.Base(settingsPath)}})
	pushModel("local-example-off", &evsTestChange{path: path.Dir(MemberHarnessConfigPath), children: []string{path.Base(MemberHarnessConfigPath)}})
	first, fetched := read("local-example-off")
	if fetched != 2 {
		t.Errorf("the first read fetched %d files, want the enclave's and the Harness file", fetched)
	}
	quiet("local-example-off", first)

	pushModel("local-example-on")
	first, _ = read("local-example-on")
	quiet("local-example-on", first)

	// the sponsor stopped this incarnation
	running.Step = EnclaveStepAdmitted
	pushFile()
	if config, err := core.modelEnclaveConfig(ctx); err == nil {
		t.Errorf("the first read after the sponsor's file no longer has the enclave running: %+v", config)
	}
}

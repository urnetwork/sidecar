//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

// What an agents' enclave asks its sponsor's vault for at each step of a run (models_egress_enclave.go).

import (
	"context"
	"errors"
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

// A template's checkout is checked before and after everything its run does. One such check goes by one read of the
// sponsor's settings, however many of its steps ask for them, and the next check sees what the sponsor changed. A read
// that failed is no step's answer, and no incarnation goes by another's read.
func TestTemplateRoomCheckReadsTheSponsorsSettingsOnce(t *testing.T) {
	world := newTestEnclaveSponsorWorld(t)
	core, enclaveId, incarnationId := world.core, world.file.EnclaveId, world.incarnation.sidecarId
	settingsPath := EnclaveSettingsPath(enclaveId)
	push := func(name string, changes ...*evsTestChange) {
		t.Helper()
		world.file.Name = name
		data, err := MarshalEnclaveSettingsFile(world.file, core.settings.Enclave)
		if err != nil {
			t.Fatal(err)
		}
		world.vault.push(append(changes, &evsTestChange{path: settingsPath, content: data, segment: true})...)
	}
	requests := 0
	world.vault.beforeRead = func(*protocol.EvsReadRequest) { requests++ }
	// each step opens a reader of its own, as the steps of a check do
	read := func(ctx context.Context, device Id) (*EnclaveDaemonSponsorSettings, error) {
		reader, err := core.EnclaveDaemonSponsorReader(enclaveId, device)
		if err != nil {
			return nil, err
		}
		return reader(ctx)
	}
	checked := errors.New("the check's steps are done")
	var steps func(ctx context.Context) error
	room := &templateRoom{ctx: t.Context(), templateRoomArgs: templateRoomArgs{device: core, enclaveId: enclaveId,
		current: func(ctx context.Context) error {
			if err := steps(ctx); err != nil {
				return err
			}
			return checked
		}}}
	check := func(what string) int {
		t.Helper()
		before := requests
		if _, _, err := room.check(t.Context(), ProgramTemplateCheckout{}); !errors.Is(err, checked) {
			t.Fatalf("%s: %v", what, err)
		}
		return requests - before
	}
	named := func(want string, count int) func(ctx context.Context) error {
		return func(ctx context.Context) error {
			for range count {
				settings, err := read(ctx, incarnationId)
				if err != nil {
					return err
				}
				if settings.Enclave.Name != want {
					t.Errorf("a step reads the enclave's name as %q, want %q", settings.Enclave.Name, want)
				}
			}
			return nil
		}
	}

	// the first step finds no file, and the next one the file that came meanwhile
	steps = func(ctx context.Context) error {
		if settings, err := read(ctx, incarnationId); !errors.Is(err, ErrEnclaveSettingsUnavailable) {
			t.Errorf("a step before there is a file: %+v, %v", settings, err)
		}
		push("first", &evsTestChange{path: path.Dir(settingsPath), children: []string{path.Base(settingsPath)}})
		return named("first", 1)(ctx)
	}
	check("a check whose first read failed")

	for _, name := range []string{"first", "second", "third"} {
		push(name)
		steps = named(name, 1)
		check("the first check after a change")
		one := check("a check with one step")
		steps = named(name, 4)
		if four := check("a check with four steps"); one == 0 || four != one {
			t.Errorf("a check with four steps asked the vault %d times, and one with one step %d times", four, one)
		}
	}

	steps = func(ctx context.Context) error {
		if err := named("third", 1)(ctx); err != nil {
			return err
		}
		if settings, err := read(ctx, world.net.sponsorDevice.sidecarId); !errors.Is(err, ErrEnclaveSettingsUnavailable) {
			t.Errorf("another device goes by this incarnation's read: %+v, %v", settings, err)
		}
		return nil
	}
	check("a check that asks for another device")
}

//go:build !ios_extension && !sidecar_http && !js && !sidecar_page

// The settings that a device reads ahead of its first start without a network (models_member_held.go; DESIGN-COMPUTE 7.10).

package sidecar

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// A running Sidecar on a disk, whose settings are the ones world's phone reads, and how each read ahead of them ended.
func newTestReadAheadSidecar(t *testing.T, world *testHeldWorld) (*Sidecar, chan error) {
	t.Helper()
	backend, err := NewSidecarOsBackend(filepath.Join(t.TempDir(), "state"))
	if err != nil {
		t.Fatal(err)
	}
	instance, enrollment := newTestEnrolledInstanceOn(t, backend)
	core := newTestRunningSidecar(t, instance, &enrollment.networkId, testSidecarSettings(newTestSidecarPlatform()))
	// support looks up the person's switches in the same file as a Sidecar starts, and what it reads is kept too. Its client ends before
	// world's vault stands, so every read that these tests see is one ahead of the settings.
	support, err := core.Support()
	if err != nil {
		t.Fatal(err)
	}
	support.Close()
	store, ended := world.process(t, world.phone), make(chan error, 8)
	store.args.held.readAheadEnded = func(err error) { ended <- err }
	components, ok := core.compute.Load().(*sidecarComputeComponents)
	if !ok {
		t.Fatal("the Sidecar has no compute components")
	}
	entries := slices.Clone(components.entries)
	index := slices.IndexFunc(entries, func(entry *sidecarComputeEntry) bool { return entry.registration.name == sidecarModelsComponentName })
	if index < 0 {
		t.Fatal("the Sidecar has no models component")
	}
	entries[index] = &sidecarComputeEntry{registration: entries[index].registration, component: &sidecarModels{
		sidecar: core, settings: world.settings, infer: world.infer, store: store, silence: store.args.held.silence,
	}}
	core.compute.Store(&sidecarComputeComponents{entries: entries})
	return core, ended
}

// How the next read ahead ended.
func awaitTestReadAhead(t *testing.T, ended chan error) error {
	t.Helper()
	select {
	case err := <-ended:
		return err
	case <-time.After(sidecarTestTimeout):
		t.Fatal("no read ahead ended")
		return nil
	}
}

// A process that starts next with the store away has the settings.
func (self *testHeldWorld) wantHeldByTheNext(t *testing.T) {
	t.Helper()
	self.vault.err = ErrStorageHolderOffline
	read, err := self.process(t, self.phone).ReadOnDevice(t.Context())
	if err != nil || !read.OnDevice || testHeldText(t, read) != "Answer in Dutch." {
		t.Fatalf("the next start without a network reads %+v: %v", read, err)
	}
}

// The Harness's start reads the settings by itself, so that the app's next start may be without a network.
func TestSettingsAreReadAheadWhenTheHarnessStarts(t *testing.T) {
	world := newTestHeldWorld(t)
	world.vault.put(world.laptop, []byte(testHeldConfig))
	core, ended := newTestReadAheadSidecar(t, world)
	if _, err := core.Harness(); err != nil {
		t.Fatal(err)
	}
	if err := awaitTestReadAhead(t, ended); err != nil {
		t.Fatal(err)
	}
	world.wantHeldByTheNext(t)
}

// The end of a local model's install reads them too, in an app that never started its Harness, and makes good a read that failed.
func TestSettingsAreReadAheadWhenAModelIsInstalled(t *testing.T) {
	for _, startsHarness := range []bool{false, true} {
		world := newTestHeldWorld(t)
		world.vault.put(world.laptop, []byte(testHeldConfig))
		core, ended := newTestReadAheadSidecar(t, world)
		if startsHarness {
			world.vault.err = ErrStorageHolderOffline
			if _, err := core.Harness(); err != nil {
				t.Fatal(err)
			}
			if err := awaitTestReadAhead(t, ended); !errors.Is(err, ErrStorageHolderOffline) {
				t.Fatalf("with the store away the Harness's read ended with %v", err)
			}
			world.vault.err = nil
		}

		// the app's own pull, its files from this test's servers
		pull, err := core.InferPull()
		if err != nil {
			t.Fatal(err)
		}
		files := newTestInferDownloadWorld(t, 2*4096, 4096)
		served, _ := newTestInferPull(t, files, testInferPullManifest(files, nil), testInferDevice("ios/arm64", InferDeviceClassPhone, 8, false), false)
		pull.download, pull.manifest, pull.device, pull.settings = served.download, served.manifest, served.device, served.settings
		if err := pull.Pull(t.Context(), "local-test-model", nil); err != nil {
			t.Fatal(err)
		}
		if err := awaitTestReadAhead(t, ended); err != nil {
			t.Fatal(err)
		}
		world.wantHeldByTheNext(t)
	}
}

// A device that keeps a copy asks the vault for nothing at either moment.
func TestSettingsWithACopyKeptAreNotReadAhead(t *testing.T) {
	world := newTestHeldWorld(t)
	world.vault.put(world.laptop, []byte(testHeldConfig))
	if _, err := world.process(t, world.phone).ReadOnDevice(t.Context()); err != nil {
		t.Fatal(err)
	}
	asked := world.vault.count
	if asked == 0 {
		t.Fatal("the first read did not ask the vault")
	}
	core, ended := newTestReadAheadSidecar(t, world)
	if _, err := core.Harness(); err != nil {
		t.Fatal(err)
	}
	if err := awaitTestReadAhead(t, ended); err != nil {
		t.Fatal(err)
	}
	pull, err := core.InferPull()
	if err != nil {
		t.Fatal(err)
	}
	pull.installed()
	if err := awaitTestReadAhead(t, ended); err != nil {
		t.Fatal(err)
	}
	if world.vault.count != asked {
		t.Errorf("a device with a copy asked the vault %d times more", world.vault.count-asked)
	}
}

// An app starts its Harness before the network's clients stand. The read waits for them, and then goes by the ones that stand.
func TestSettingsReadAheadWaitsForTheNetworksClients(t *testing.T) {
	core := newTestMemberConfigCore(t, testHeldConfig, clockOrReal(nil)).core
	store, err := core.MemberHarnessConfig()
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	store.args.held.readAheadEnded = func(err error) { ended <- err }
	setReplica := func(replica interface{ Close() }) interface{ Close() } {
		core.memberReplicaLock.Lock()
		defer core.memberReplicaLock.Unlock()
		before := core.memberReplica
		core.memberReplica = replica
		core.notifyMemberReplicaWithLock()
		return before
	}
	replica := setReplica(nil)
	core.ReadSettingsAhead()
	awaitTestState(t, "a read ahead that waits for the clients", func() bool {
		core.memberReplicaLock.Lock()
		defer core.memberReplicaLock.Unlock()
		return core.memberReplicaWake != nil
	})
	if store.holdsCopy(t.Context()) {
		t.Fatal("a copy came with no client to read it")
	}
	setReplica(replica)
	if err := awaitTestReadAhead(t, ended); err != nil {
		t.Fatal(err)
	}
	if !store.holdsCopy(t.Context()) {
		t.Error("the device keeps no copy of what it read")
	}
}

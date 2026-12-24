//go:build !sidecar_http && !js && !ios_extension

package sidecar

import (
	"context"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// An enrolled Sidecar on a disk, with a store component, and the directories the store, the TLS certificates and the
// bridge keep for its network and for another one.
type testNetworkEraseWorld struct {
	*testEnrollWorld
	directory string
	networkId Id
	store     *testStoreComponent
	// of the network, and of another network of the same instance
	own   []string
	other []string
}

func newTestNetworkEraseWorld(t *testing.T) *testNetworkEraseWorld {
	t.Helper()
	backend, directory := newTestOsBackend(t)
	world := &testNetworkEraseWorld{testEnrollWorld: newTestEnrollWorldOn(t, backend), directory: directory}
	world.store = &testStoreComponent{testComponent: newTestComponent("store"), platform: world.platform, called: NewMonitorValue(0)}
	if _, err := world.sidecar.AddComponent(world.store); err != nil {
		t.Fatal(err)
	}
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	world.networkId = world.sidecar.Identity().NetworkId
	otherNetworkId := NewId()
	paths := func(networkId Id) []string {
		return []string{
			networkFilePath(networkId, "kept/file"),
			"store/" + StorageStoreDirectoryName(networkId, nil) + "/seg/object",
			"store/" + StorageStoreDirectoryName(networkId, make([]byte, 32)) + "/seg/object",
			"tls/" + networkId.String() + "/client.pem",
			"bridge/" + networkId.String() + "/posture",
		}
	}
	world.own, world.other = paths(world.networkId), paths(otherNetworkId)
	for _, path := range append(slices.Clone(world.own), world.other...) {
		file := filepath.Join(directory, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return world
}

func (self *testNetworkEraseWorld) exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(filepath.Join(self.directory, filepath.FromSlash(path)))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// Every file of the network is there, or none is, its folders included; the other network's are there in any case.
func (self *testNetworkEraseWorld) assertOwn(t *testing.T, there bool) {
	t.Helper()
	for _, path := range self.own {
		if self.exists(t, path) != there {
			t.Errorf("%s there %t, want %t", path, !there, there)
		}
		if !there && self.exists(t, filepath.ToSlash(filepath.Dir(path))) {
			t.Errorf("the folder of %s stayed", path)
		}
	}
	if self.exists(t, keychainWrapPath(self.networkId)) != there {
		t.Errorf("the keychain there %t, want %t", !there, there)
	}
	for _, path := range self.other {
		if !self.exists(t, path) {
			t.Errorf("%s of another network is gone", path)
		}
	}
}

// Another start of the same state directory, on backend or on the disk itself for nil.
func (self *testNetworkEraseWorld) reopen(t *testing.T, wrap func(backend *osStoreBackend) SidecarStoreBackend) *SidecarInstance {
	t.Helper()
	if err := self.sidecar.CloseAndWait(context.Background()); err != nil {
		t.Fatal(err)
	}
	self.instance.Close()
	backend, err := NewSidecarOsBackend(self.directory)
	if err != nil {
		t.Fatal(err)
	}
	if wrap != nil {
		backend = wrap(backend.(*osStoreBackend))
	}
	self.instance = newInstanceOn(t, backend, newFakeKeyStore())
	return self.instance
}

// Fails to remove what lies outside net/, as a disk that errs or a file another program holds does.
type testNetworkEraseFailingBackend struct {
	*osStoreBackend
}

func (self *testNetworkEraseFailingBackend) eraseNetworkDirectories(networkId Id) error {
	return ErrSidecarStoreFailed
}

// Only a person's confirmed act for this very network erases; then everything of it goes, the store this device holds
// too, once nothing runs of it any more, and nothing is asked of api, where the account is gone. Another network's
// files stay.
func TestErasingADeletedNetworkTakesAllOfItAndNothingElse(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	for _, refused := range []struct {
		networkId Id
		origin    SidecarActOrigin
		harness   bool
		want      error
	}{
		{networkId: world.networkId, origin: SidecarActMcp, want: ErrSidecarActMode},
		{networkId: world.networkId, origin: SidecarActHook, want: ErrSidecarActMode},
		{networkId: world.networkId, origin: SidecarActUnconfirmed, want: ErrSidecarActMode},
		{networkId: world.networkId, origin: SidecarActConfirmed, harness: true, want: ErrSidecarActMode},
		{networkId: NewId(), origin: SidecarActConfirmed, want: ErrSidecarEraseOtherNetwork},
		{networkId: Id{}, origin: SidecarActConfirmed, want: ErrSidecarEraseOtherNetwork},
	} {
		if err := world.sidecar.EraseDeletedNetwork(t.Context(), refused.networkId, refused.origin, refused.harness); !errors.Is(err, refused.want) {
			t.Fatalf("%+v: %v", refused, err)
		}
	}
	world.assertOwn(t, true)
	if len(world.instance.Networks()) != 1 {
		t.Fatal("a refused erase dropped the network's record")
	}

	asked := len(world.api.requestedPaths())
	if err := world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.assertOwn(t, false)
	if paths := world.api.requestedPaths()[asked:]; len(paths) != 0 {
		t.Errorf("the erase asked api: %q", paths)
	}
	calls := world.store.awaitCalls(t, 2)
	if len(calls) != 2 {
		t.Errorf("the store component heard %q, want its opening and one close", calls)
	}
	if records := world.instance.Networks(); len(records) != 0 || world.instance.networkErasePending(world.networkId) {
		t.Errorf("records %v, still marked %t", records, world.instance.networkErasePending(world.networkId))
	}
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.State == SidecarStateUnenrolled })
	if err := world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false); !errors.Is(err, ErrSidecarNoIdentity) {
		t.Errorf("an erase with nothing left: %v", err)
	}
}

// One device in two networks, a person's own and a Team, both running: ending either leaves the other as it was. It
// stays online on its own keys, its store never closes, and the next start opens it.
func TestErasingOneOfTwoNetworksLeavesTheOtherRunning(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	platform, api := newTestSidecarPlatform(), newTestEnrollApi(t)
	second := newTestRunningSidecar(t, world.instance, nil, testSidecarSettings(platform))
	second.sidecarApi.setTransport(api)
	second.hostStores = func() []SidecarHostCredentialStore { return nil }
	store := &testStoreComponent{testComponent: newTestComponent("store"), platform: platform, called: NewMonitorValue(0)}
	if _, err := second.AddComponent(store); err != nil {
		t.Fatal(err)
	}
	if err := second.Enroll(t.Context(), &SidecarEnrollCredential{AuthKey: testAuthKeyBearer()}); err != nil {
		t.Fatal(err)
	}
	platform.connected.Set(true)
	awaitSidecarStatus(t, second, atStatus(SidecarStateOnline, 1))
	identity := second.Identity()
	if identity.NetworkId == world.networkId {
		t.Fatal("want two networks")
	}
	if err := world.instance.secrets(identity.NetworkId, "test").Put("kept", []byte("the other network's")); err != nil {
		t.Fatal(err)
	}

	for _, wrong := range []*Sidecar{world.sidecar, second} {
		// each Sidecar ends its own network and no other's, whichever id it is handed
		other := identity.NetworkId
		if wrong == second {
			other = world.networkId
		}
		if err := wrong.EraseDeletedNetwork(t.Context(), other, SidecarActConfirmed, false); !errors.Is(err, ErrSidecarEraseOtherNetwork) {
			t.Fatalf("an erase of another network than its own: %v", err)
		}
	}
	calls := len(store.awaitCalls(t, 1))
	if err := world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.assertOwn(t, false)

	intact := func(instance *SidecarInstance) {
		t.Helper()
		records := instance.Networks()
		if len(records) != 1 || records[0].NetworkId != identity.NetworkId || records[0].SidecarId != identity.SidecarId {
			t.Fatalf("the records left: %+v", records)
		}
		kept, err := instance.secrets(identity.NetworkId, "test").Get("kept")
		if err != nil || string(kept) != "the other network's" {
			t.Errorf("the other network's file reads %q, %v", kept, err)
		}
		record, err := loadSidecarIdentity(instance.secrets(identity.NetworkId, sidecarCoreSecretsNamespace))
		if err != nil {
			t.Fatalf("the other network's keys: %v", err)
		}
		record.keys.erase()
	}
	intact(world.instance)
	if status := second.Status(); status.State != SidecarStateOnline || status.Generation != 1 {
		t.Errorf("the other network's Sidecar is %+v", status)
	}
	if now := len(store.awaitCalls(t, calls)); now != calls {
		t.Errorf("the other network's store heard %d calls, had heard %d", now, calls)
	}
	if err := second.CloseAndWait(context.Background()); err != nil {
		t.Fatal(err)
	}
	reopened := world.reopen(t, nil)
	if err := reopened.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	intact(reopened)
}

// A device that stops after the mark never opens the network again: the next start erases it before anything runs. One
// whose files do not go keeps the mark, start after start, its key gone the first time, until they do.
func TestAnEraseCutShortGoesOnAtTheNextStart(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	if err := world.sidecar.BeginNetworkErase(t.Context(), world.networkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.assertOwn(t, true)

	failing := func(backend *osStoreBackend) SidecarStoreBackend {
		return &testNetworkEraseFailingBackend{osStoreBackend: backend}
	}
	for range 2 {
		instance := world.reopen(t, failing)
		if len(instance.Networks()) != 0 || !instance.networkErasePending(world.networkId) {
			t.Fatalf("after a start that could not erase: records %v, marked %t", instance.Networks(), instance.networkErasePending(world.networkId))
		}
		if world.exists(t, keychainWrapPath(world.networkId)) || !world.exists(t, world.own[1]) {
			t.Fatal("want the key gone and the store waiting")
		}
		if err := instance.FinishNetworkErase(world.networkId); !errors.Is(err, ErrSidecarErasePending) || !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("an erase that failed: %v", err)
		}
		if _, err := instance.createKeychain(world.networkId); !errors.Is(err, ErrSidecarErasePending) {
			t.Fatalf("a new keychain for a network being erased: %v", err)
		}
	}
	instance := world.reopen(t, nil)
	world.assertOwn(t, false)
	if len(instance.Networks()) != 0 || instance.networkErasePending(world.networkId) {
		t.Fatalf("after the last start: records %v, marked %t", instance.Networks(), instance.networkErasePending(world.networkId))
	}
}

// Another device hears that the account is gone by its own token's refusal: it says so, erases nothing, at a restart
// neither, and erases with no answer of api once the person asks.
func TestARefusalForADeletedNetworkErasesNothingByItself(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	manager := world.sidecar.runningGeneration().tokenManager.Load()
	reason := manager.refusedReason(&SidecarApiError{Status: http.StatusUnauthorized, Code: SidecarApiCodeNetworkDeleted})
	if reason != SidecarReasonNetworkDeleted {
		t.Fatalf("network_deleted reads %s", reason)
	}
	manager.end(reason)
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateUnenrolled && status.Reason == SidecarReasonNetworkDeleted
	})
	world.assertOwn(t, true)
	if err := world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	world.assertOwn(t, false)

	restarted := newTestNetworkEraseWorld(t)
	instance := restarted.reopen(t, nil)
	restarted.assertOwn(t, true)
	if len(instance.Networks()) != 1 {
		t.Fatal("a restart dropped a network nobody asked to erase")
	}
}

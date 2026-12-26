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
	"strings"
	"testing"
	"time"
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
	return newTestNetworkEraseWorldOn(t, nil)
}

// See newTestNetworkEraseWorld. On the backend wrap makes of the disk's, or the disk's itself for nil.
func newTestNetworkEraseWorldOn(t *testing.T, wrap func(backend *osStoreBackend) SidecarStoreBackend) *testNetworkEraseWorld {
	t.Helper()
	backend, directory := newTestOsBackend(t)
	if wrap != nil {
		backend = wrap(backend.(*osStoreBackend))
	}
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
			"shared/" + networkId.String() + "/token/a file.pdf",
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

// Every file of the network is there, or none is, its folders included; the other network's are there in any case, byte
// for byte.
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
		if content, err := os.ReadFile(filepath.Join(self.directory, filepath.FromSlash(path))); err != nil || string(content) != path {
			t.Errorf("%s of another network reads %q, %v", path, content, err)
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

func (self *testNetworkEraseFailingBackend) eraseNetworkDirectories(networkId Id, keepStores bool) error {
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
	// the device's own sync may have asked once more before the erase ended it
	paths := slices.DeleteFunc(slices.Clone(world.api.requestedPaths()[asked:]), func(path string) bool { return strings.HasPrefix(path, "/sidecar/sync/") })
	if len(paths) != 0 {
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
	if err := world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false); err != nil || world.instance.networkErasePending(world.networkId) {
		t.Errorf("an erase with nothing left: %v, marked %t", err, world.instance.networkErasePending(world.networkId))
	}
}

// One device in two networks, a person's own and a Team, both running: ending either leaves the other as it was. It
// stays online on its own keys, its store never closes, and the next start opens it.
func TestErasingOneOfTwoNetworksLeavesTheOtherRunning(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	platform, api := newTestSidecarPlatform(), newTestEnrollApi(t)
	second := newTestRunningSidecar(t, world.instance, nil, testSidecarSettings(platform))
	second.sidecarApi.setTransport(api)
	second.hostStores = func(bool) []SidecarHostCredentialStore { return nil }
	store := &testStoreComponent{testComponent: newTestComponent("store"), platform: platform, called: NewMonitorValue(0)}
	if _, err := second.AddComponent(store); err != nil {
		t.Fatal(err)
	}
	// a Sidecar reads as locked until its first pass
	awaitSidecarStatus(t, second, atStatus(SidecarStateUnenrolled, 0))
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
	for _, networkId := range []Id{world.networkId, identity.NetworkId} {
		if world.instance.networkErasePending(networkId) {
			t.Fatal("a refused erase marked a network")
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

// An enrollment that was cut off before sidecar.json recorded it leaves the network's keys and no device. Once the
// account is deleted they go too, from a Sidecar that is in no network, at once or, after a kill between the mark and the
// removal, at the next start. It ends no network another Sidecar of the instance is in.
func TestErasingTakesWhatACutOffEnrollmentLeft(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	unenrolled := newTestRunningSidecar(t, world.instance, nil, testSidecarSettings(newTestSidecarPlatform()))
	cutOff := func(instance *SidecarInstance) Id {
		t.Helper()
		networkId := NewId()
		opened, err := instance.createKeychain(networkId)
		if err != nil {
			t.Fatal(err)
		}
		if err := opened.secrets(sidecarCoreSecretsNamespace).Put("seed", []byte("synthetic")); err != nil {
			t.Fatal(err)
		}
		return networkId
	}
	left := func(instance *SidecarInstance, networkId Id) (there bool, marked bool) {
		t.Helper()
		return world.exists(t, networkDirectoryPath(networkId)), instance.networkErasePending(networkId)
	}

	networkId := cutOff(world.instance)
	if there, _ := left(world.instance, networkId); !there {
		t.Fatal("the enrollment left nothing")
	}
	for _, refused := range []struct {
		networkId Id
		origin    SidecarActOrigin
		harness   bool
		want      error
	}{
		{networkId: networkId, origin: SidecarActMcp, want: ErrSidecarActMode},
		{networkId: networkId, origin: SidecarActConfirmed, harness: true, want: ErrSidecarActMode},
		{networkId: world.networkId, origin: SidecarActConfirmed, want: ErrSidecarEraseOtherNetwork},
		{networkId: Id{}, origin: SidecarActConfirmed, want: ErrSidecarEraseOtherNetwork},
	} {
		if err := unenrolled.EraseDeletedNetwork(t.Context(), refused.networkId, refused.origin, refused.harness); !errors.Is(err, refused.want) {
			t.Fatalf("%+v: %v", refused, err)
		}
		if there, marked := left(world.instance, networkId); !there || marked || world.instance.networkErasePending(world.networkId) {
			t.Fatalf("%+v: a refused erase changed something", refused)
		}
	}
	if err := unenrolled.EraseDeletedNetwork(t.Context(), networkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	if there, marked := left(world.instance, networkId); there || marked {
		t.Errorf("after the erase: there %t, marked %t", there, marked)
	}

	killed := cutOff(world.instance)
	if err := unenrolled.BeginNetworkErase(t.Context(), killed, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	if there, marked := left(world.instance, killed); !there || !marked {
		t.Fatalf("after the mark: there %t, marked %t", there, marked)
	}
	// an enrollment that still runs records nothing any more
	err := world.instance.RecordNetwork(SidecarNetworkRecord{NetworkId: killed, ClientId: NewId(), SidecarId: NewId(), ConnectInstanceId: NewId()})
	if !errors.Is(err, ErrSidecarErasePending) {
		t.Fatalf("a record for a network being erased: %v", err)
	}
	if err := unenrolled.CloseAndWait(context.Background()); err != nil {
		t.Fatal(err)
	}
	reopened := world.reopen(t, nil)
	if there, marked := left(reopened, killed); there || marked {
		t.Errorf("after the next start: there %t, marked %t", there, marked)
	}
	if records := reopened.Networks(); len(records) != 1 || records[0].NetworkId != world.networkId {
		t.Errorf("the records left: %+v", records)
	}
	world.assertOwn(t, true)
}

// A sign-out where an enrollment was cut off takes the keys it left, when the caller names the network the person is signed
// in to. Storage that an earlier sign-out left there stays, and a network that another Sidecar here is in loses nothing.
func TestASignOutTakesWhatACutOffEnrollmentLeft(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	unenrolled := newTestRunningSidecar(t, world.instance, nil, testSidecarSettings(newTestSidecarPlatform()))
	networkId := NewId()
	opened, err := world.instance.createKeychain(networkId)
	if err != nil {
		t.Fatal(err)
	}
	if err := opened.secrets(sidecarCoreSecretsNamespace).Put("seed", []byte("synthetic")); err != nil {
		t.Fatal(err)
	}
	object := "store/" + StorageStoreDirectoryName(networkId, nil) + "/seg/object"
	file := filepath.Join(world.directory, filepath.FromSlash(object))
	if err := errors.Join(os.MkdirAll(filepath.Dir(file), 0o700), os.WriteFile(file, []byte("synthetic"), 0o600)); err != nil {
		t.Fatal(err)
	}
	leftAt := time.UnixMilli(1_700_000_000_000)
	if err := func() error {
		world.instance.operationLock.Lock()
		defer world.instance.operationLock.Unlock()
		return world.instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.leaveStores(networkId, true, false, leftAt)
			return nil
		})
	}(); err != nil {
		t.Fatal(err)
	}

	for _, refused := range []struct {
		args SidecarLogoutArgs
		want error
	}{
		{args: SidecarLogoutArgs{Origin: SidecarActConfirmed}, want: ErrSidecarNoIdentity},
		{args: SidecarLogoutArgs{NetworkId: networkId}, want: ErrSidecarActMode},
		{args: SidecarLogoutArgs{NetworkId: networkId, Origin: SidecarActConfirmed, HarnessAncestor: true}, want: ErrSidecarActMode},
		{args: SidecarLogoutArgs{NetworkId: world.networkId, Origin: SidecarActConfirmed}, want: ErrSidecarNoIdentity},
	} {
		if err := unenrolled.LogoutWith(t.Context(), &refused.args); !errors.Is(err, refused.want) {
			t.Fatalf("%+v: %v", refused.args, err)
		}
		if !world.exists(t, networkDirectoryPath(networkId)) || world.instance.networkErasePending(networkId) || world.instance.networkErasePending(world.networkId) {
			t.Fatalf("%+v: a refused sign-out changed something", refused.args)
		}
	}
	args := &SidecarLogoutArgs{NetworkId: networkId, Origin: SidecarActConfirmed}
	for range 2 {
		// the second one finds nothing, and says no other than the first
		if err := unenrolled.LogoutWith(t.Context(), args); err != nil {
			t.Fatal(err)
		}
		if world.exists(t, networkDirectoryPath(networkId)) || world.instance.networkErasePending(networkId) {
			t.Error("the keys of the enrollment stayed")
		}
	}
	kept := world.instance.KeptStorage()
	if !world.exists(t, object) || len(kept) != 1 || kept[0].NetworkId != networkId || kept[0].KeptAtMs != leftAt.UnixMilli() {
		t.Errorf("the storage of the earlier sign-out: there %t, %+v", world.exists(t, object), kept)
	}
	world.assertOwn(t, true)
}

// An enrollment's record is written only while the keychain holds the very identity it names: not once the network was
// erased or signed out of, nor over the keys of another enrollment that came after. A lock in between undoes nothing.
func TestAnEnrollmentIsRecordedOnlyWithItsKeys(t *testing.T) {
	enrolled := func() (*SidecarInstance, SidecarNetworkRecord) {
		t.Helper()
		sidecar, instance, _ := newIdentityTestSidecar(t)
		identity := sidecar.currentIdentity()
		return instance, SidecarNetworkRecord{
			NetworkId: identity.NetworkId, ClientId: identity.ClientId, SidecarId: identity.SidecarId, ConnectInstanceId: NewId(), Generation: identity.Generation,
		}
	}
	instance, record := enrolled()
	another := record
	another.SidecarId = NewId()
	if err := instance.commitEnrollment(another, false, nil); !errors.Is(err, ErrSidecarNoIdentity) {
		t.Fatalf("a record over another enrollment's keys: %v", err)
	}
	if err := instance.commitEnrollment(record, false, nil); err != nil || len(instance.Networks()) != 1 {
		t.Fatalf("a record with its keys: %v, %+v", err, instance.Networks())
	}

	locked, record := enrolled()
	locked.Lock()
	if err := locked.commitEnrollment(record, false, nil); err != nil || len(locked.Networks()) != 1 {
		t.Fatalf("a record after a lock: %v, %+v", err, locked.Networks())
	}

	for _, lock := range []bool{false, true} {
		gone, record := enrolled()
		if err := gone.markNetworkErase(record.NetworkId, false); err != nil {
			t.Fatal(err)
		}
		if err := gone.FinishNetworkErase(record.NetworkId); err != nil || gone.networkErasePending(record.NetworkId) {
			t.Fatalf("the erase: %v", err)
		}
		if lock {
			gone.Lock()
		}
		if err := gone.commitEnrollment(record, false, nil); !errors.Is(err, ErrSidecarNoIdentity) || len(gone.Networks()) != 0 {
			t.Fatalf("a record for keys that are gone, locked %t: %v, %+v", lock, err, gone.Networks())
		}
	}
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

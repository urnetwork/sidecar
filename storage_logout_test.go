//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// What a sign-out does with the store this device holds (storage_logout.go, identity_logout.go; owner decision 1187):
// who counts as another user of it, which directories can't be read, that a refusal changes nothing, that a sign-out cut
// short anywhere is finished by the next start, and that a session api ended takes nothing. Synthetic values only.

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The answer for net's owner device, at the log's tip.
func (self *testConfigNet) logoutStorage() *SidecarLogoutStorage {
	self.t.Helper()
	state := self.log.State()
	acl, err := state.Acl()
	if err != nil {
		self.t.Fatal(err)
	}
	return storageLogoutOf(state, acl, self.owner.sidecarId)
}

// Another device counts however long it is away, and another person with no device too, until each is removed; then the
// store is this device's own again, and it may sign itself out though it is the network's last.
func TestASignOutCountsEveryDeviceAndPersonInTheStoresLog(t *testing.T) {
	net := newTestConfigNet(t)
	net.createGeneralRepo("files")
	if held := net.logoutStorage(); held.State != SidecarLogoutStorageOwn || held.FolderCount != 1 || len(held.Others) != 0 {
		t.Fatalf("a device alone: %+v", held)
	}

	away := net.device("away", net.ownerMemberId)
	net.admitDevice(net.owner, away, 0)
	net.timeMs += 400 * 24 * 60 * 60 * 1000
	held := net.logoutStorage()
	if want := []SidecarLogoutOther{{SidecarId: away.sidecarId, MemberId: net.ownerMemberId, Mine: true}}; held.State != SidecarLogoutStorageShared ||
		!slices.Equal(held.Others, want) {
		t.Fatalf("with a device that is away: %+v", held)
	}
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(away, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if held := net.logoutStorage(); held.State != SidecarLogoutStorageOwn || len(held.Others) != 0 {
		t.Fatalf("once that device is removed: %+v", held)
	}

	personId := testConfigId("person")
	net.admitMember(net.owner, personId, bridge.MemberRole_MEMBER_ROLE_MEMBER)
	held = net.logoutStorage()
	if want := []SidecarLogoutOther{{MemberId: personId}}; held.State != SidecarLogoutStorageShared || !slices.Equal(held.Others, want) {
		t.Fatalf("with a person who has no device: %+v", held)
	}
	theirs := net.device("theirs", personId)
	net.admitDevice(net.owner, theirs, 0)
	held = net.logoutStorage()
	if want := []SidecarLogoutOther{{SidecarId: theirs.sidecarId, MemberId: personId}}; !slices.Equal(held.Others, want) {
		t.Fatalf("with that person's device: %+v", held)
	}

	alone := newTestConfigNetNamed(t, "alone")
	alone.mustPost(alone.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, alone.revocation(alone.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED))
	// a sign-out cut short after that asks again, and still finds nobody else
	if held := alone.logoutStorage(); held.State != SidecarLogoutStorageOwn {
		t.Fatalf("after its own sign-out: %+v", held)
	}
}

// A store is nobody's any more only once finished moves freed every repo it has: one left behind keeps it.
func TestASignOutAsksForAStoreAMoveLeftSomethingIn(t *testing.T) {
	net := newTestConfigNet(t)
	first, second := net.createGeneralRepo("first"), net.createGeneralRepo("second")
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		freed map[Id]bool
		want  bool
	}{
		{name: "no move", want: false},
		{name: "one repo left", freed: map[Id]bool{first: true}, want: false},
		{name: "every repo freed", freed: map[Id]bool{first: true, second: true}, want: true},
	} {
		if moved := storageLogoutMoved(acl, c.freed); moved != c.want {
			t.Errorf("%s: moved %t, want %t", c.name, moved, c.want)
		}
	}
}

// What a device answers by the directories it has: nothing for no store and for one with no log yet, and unknown for a
// store it can't read, whatever is wrong with it.
func TestASignOutCantTakeAStoreItCantRead(t *testing.T) {
	for _, c := range []struct {
		name    string
		engines bool
		// made under store/, by the current directory's name
		directories []string
		want        SidecarLogoutStorageState
	}{
		{name: "no store", engines: true, want: SidecarLogoutStorageNone},
		{name: "a store not begun", engines: true, directories: []string{""}, want: SidecarLogoutStorageNone},
		{name: "a move's second store", engines: true, directories: []string{"", "-0011223344556677"}, want: SidecarLogoutStorageUnknown},
		{name: "a second store alone", engines: true, directories: []string{"-0011223344556677"}, want: SidecarLogoutStorageUnknown},
		{name: "no engines to read it", directories: []string{""}, want: SidecarLogoutStorageUnknown},
	} {
		backend, directory := newTestOsBackend(t)
		instance := newInstanceOn(t, backend, newFakeKeyStore())
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		enrollTestNetwork(t, instance, testNetworkId)
		sidecar := newTestStorageSidecar(t, instance, NewId())
		// the network's storage is hosted, so nothing opens here by itself
		sidecar.setStorageLimits(&QuotaLimits{Tier: "pro"})
		component := newTestStorageComponent(t, sidecar, true)
		component.fs = nil
		if !c.engines {
			component.engines = nil
		}
		for _, suffix := range c.directories {
			if err := os.MkdirAll(filepath.Join(directory, storeTreeName, StorageStoreDirectoryName(testNetworkId, nil)+suffix), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		held, err := component.logoutStorage(t.Context(), testNetworkId)
		if err != nil || held.State != c.want {
			t.Errorf("%s: %+v, %v, want %s", c.name, held, err, c.want)
		}
	}
}

// Sets what each sign-out reads of the storage here, for the test.
func setTestLogoutStorage(t *testing.T, held *SidecarLogoutStorage) {
	t.Helper()
	read := sidecarLogoutStorage
	t.Cleanup(func() { sidecarLogoutStorage = read })
	sidecarLogoutStorage = func(ctx context.Context, sidecar *Sidecar, networkId Id) (*SidecarLogoutStorage, error) {
		return held, nil
	}
}

// The person's yes to losing the store, and to leaving one that can't be read.
var (
	testLogoutDeletes = &SidecarLogoutArgs{DeleteStorage: true, Origin: SidecarActConfirmed}
	testLogoutKeeps   = &SidecarLogoutArgs{KeepUnreadableStorage: true, Origin: SidecarActConfirmed}
)

// Every refusal comes before anything is signed: api is asked nothing, the device stays in its network, and every file
// stays. Neither yes stands for the other, none reaches a store that others use, and an agent's yes, or one nobody
// confirmed, is no yes.
func TestARefusedSignOutChangesNothing(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	asked := len(world.api.requestedPaths())
	for _, c := range []struct {
		state SidecarLogoutStorageState
		args  *SidecarLogoutArgs
		want  error
	}{
		{state: SidecarLogoutStorageOwn, args: &SidecarLogoutArgs{}, want: ErrSidecarLogoutStorageOwn},
		{state: SidecarLogoutStorageOwn, args: testLogoutKeeps, want: ErrSidecarLogoutStorageOwn},
		{state: SidecarLogoutStorageOwn, args: &SidecarLogoutArgs{DeleteStorage: true, Origin: SidecarActConfirmed, HarnessAncestor: true}, want: ErrSidecarActMode},
		{state: SidecarLogoutStorageOwn, args: &SidecarLogoutArgs{DeleteStorage: true, Origin: SidecarActUnconfirmed}, want: ErrSidecarActMode},
		{state: SidecarLogoutStorageShared, args: &SidecarLogoutArgs{}, want: ErrSidecarLogoutStorageShared},
		{state: SidecarLogoutStorageShared, args: testLogoutDeletes, want: ErrSidecarLogoutStorageShared},
		{state: SidecarLogoutStorageShared, args: testLogoutKeeps, want: ErrSidecarLogoutStorageShared},
		{state: SidecarLogoutStorageUnknown, args: &SidecarLogoutArgs{}, want: ErrSidecarLogoutStorageUnknown},
		{state: SidecarLogoutStorageUnknown, args: testLogoutDeletes, want: ErrSidecarLogoutStorageUnknown},
		{state: SidecarLogoutStorageUnknown, args: &SidecarLogoutArgs{KeepUnreadableStorage: true, Origin: SidecarActConfirmed, HarnessAncestor: true}, want: ErrSidecarActMode},
	} {
		setTestLogoutStorage(t, &SidecarLogoutStorage{State: c.state})
		if err := world.sidecar.LogoutWith(t.Context(), c.args); !errors.Is(err, c.want) {
			t.Errorf("%s, %+v: %v, want %v", c.state, c.args, err, c.want)
		}
	}
	world.assertOwn(t, true)
	document := world.instance.currentDocument()
	if world.sidecar.Identity() == nil || len(document.NetworkRecords) != 1 || len(document.ErasingNetworks) != 0 ||
		len(document.LeftStores) != 0 || world.instance.workspacesErased(world.networkId) {
		t.Errorf("a refused sign-out left the network: %+v", document)
	}
	if paths := world.api.requestedPaths()[asked:]; slices.Contains(paths, "/network/remove-client") {
		t.Errorf("a refused sign-out asked api %v", paths)
	}
}

// Fails a sign-out's removal at one step, as a kill there would leave the disk.
type testLogoutCutBackend struct {
	*osStoreBackend
	at string
}

func (self *testLogoutCutBackend) Remove(path string) error {
	if self.at == "after the mark" && strings.HasPrefix(path, networkTreeName+"/") {
		return ErrSidecarStoreFailed
	}
	return self.osStoreBackend.Remove(path)
}

func (self *testLogoutCutBackend) removeLogoutNetworkDirectory(networkId Id) error {
	if self.at == "after the key" {
		return ErrSidecarStoreFailed
	}
	return self.osStoreBackend.removeLogoutNetworkDirectory(networkId)
}

func (self *testLogoutCutBackend) eraseNetworkDirectories(networkId Id, keepStores bool) error {
	if self.at == "before the store" {
		return ErrSidecarStoreFailed
	}
	if err := self.osStoreBackend.eraseNetworkDirectories(networkId, keepStores); err != nil {
		return err
	}
	if self.at == "after the store" {
		return ErrSidecarStoreFailed
	}
	return nil
}

func (self *testLogoutCutBackend) eraseNetworkStores(networkId Id) error {
	if self.at == "at the kept store" {
		return ErrSidecarStoreFailed
	}
	return self.osStoreBackend.eraseNetworkStores(networkId)
}

// The person's yes takes the store with the network, its certificates and the bridge's settings. Cut short between the
// mark and the key, the key and the rest of net/, that and the store, or the store and the mark's end, no start opens the
// network again, and the next one finishes it before anything runs. Another network's files stay.
func TestASignOutCutShortIsFinishedByTheNextStart(t *testing.T) {
	for _, at := range []string{"nowhere", "after the mark", "after the key", "before the store", "after the store"} {
		world := newTestNetworkEraseWorldOn(t, func(backend *osStoreBackend) SidecarStoreBackend {
			return &testLogoutCutBackend{osStoreBackend: backend, at: at}
		})
		world.installAuthority(t, nil)
		setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageOwn})
		err := world.sidecar.LogoutWith(t.Context(), testLogoutDeletes)
		if at == "nowhere" {
			if err != nil {
				t.Fatal(err)
			}
			world.assertOwn(t, false)
		} else if !errors.Is(err, ErrSidecarErasePending) || !errors.Is(err, ErrSidecarStoreFailed) {
			t.Fatalf("%s: %v", at, err)
		}
		if world.sidecar.Identity() != nil || len(world.instance.Networks()) != 0 || world.instance.networkErasePending(world.networkId) != (at != "nowhere") {
			t.Errorf("%s: after the sign-out the device is in %v", at, world.instance.Networks())
		}
		if stands := world.exists(t, keychainWrapPath(world.networkId)); stands != (at == "after the mark") {
			t.Errorf("%s: the key there %t", at, stands)
		}
		if stands := world.exists(t, world.own[1]); stands != (at != "nowhere" && at != "after the store") {
			t.Errorf("%s: the store there %t", at, stands)
		}
		instance := world.reopen(t, nil)
		world.assertOwn(t, false)
		if len(instance.Networks()) != 0 || instance.networkErasePending(world.networkId) {
			t.Errorf("%s: the next start still has the network", at)
		}
	}
}

// The network's stores are there or not, and everything else of it is gone.
func (self *testNetworkEraseWorld) assertStoresAlone(t *testing.T, there bool) {
	t.Helper()
	for i, path := range append(slices.Clone(self.own), keychainWrapPath(self.networkId)) {
		if want := there && (i == 1 || i == 2); self.exists(t, path) != want {
			t.Errorf("%s there %t, want %t", path, !want, want)
		}
	}
}

// A sign-out killed once api removed the client, before this device's mark: the yes wasn't kept, so the next start erases
// nothing and asks again, and that sign-out ends though api knows the client's token no more. While api can't be reached,
// a sign-out changes nothing.
func TestASignOutKilledBeforeTheMarkIsAskedForAgain(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageOwn})
	world.installAuthority(t, nil)
	// the client is removed, and this device never hears the answer
	world.api.removeRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
	if err := world.sidecar.LogoutWith(t.Context(), testLogoutDeletes); err == nil || errors.Is(err, ErrSidecarErasePending) {
		t.Fatalf("a sign-out api didn't answer: %v", err)
	}
	instance := world.reopen(t, nil)
	world.assertOwn(t, true)
	if len(instance.Networks()) != 1 || instance.networkErasePending(world.networkId) {
		t.Fatalf("the next start has %v", instance.Networks())
	}
	if err := instance.Unlock(testPass); err != nil {
		t.Fatal(err)
	}
	again := newTestRunningSidecar(t, instance, &world.networkId, testSidecarSettings(newTestSidecarPlatform()))
	again.sidecarApi.setTransport(world.api)
	awaitSidecarStatus(t, again, func(status SidecarStatus) bool { return status.State == SidecarStateOffline })
	installTestRevocationAuthority(t, again, again.currentIdentity().SidecarId, nil)
	if err := again.Logout(t.Context()); !errors.Is(err, ErrSidecarLogoutStorageOwn) {
		t.Fatalf("a sign-out with no word on the storage: %v", err)
	}
	world.assertOwn(t, true)
	world.api.removeRefusal = &testApiRefusal{status: http.StatusUnauthorized, code: "unauthorized"}
	if err := again.LogoutWith(t.Context(), testLogoutDeletes); err != nil {
		t.Fatal(err)
	}
	world.assertOwn(t, false)
	if len(instance.Networks()) != 0 {
		t.Errorf("signed out, and still in %v", instance.Networks())
	}
}

// What the files of the network's two stores take.
func (self *testNetworkEraseWorld) storesByteCount(t *testing.T) int64 {
	t.Helper()
	byteCount := int64(0)
	for _, path := range self.own[1:3] {
		info, err := os.Stat(filepath.Join(self.directory, path))
		if err != nil {
			t.Fatal(err)
		}
		byteCount += info.Size()
	}
	if byteCount == 0 {
		t.Fatal("the stores are empty")
	}
	return byteCount
}

// Storage that can't be read stays through the sign-out, whole or cut short, and through every start after it, and
// everything else goes. Its note names the network until this device is in it again.
func TestASignOutLeavesStorageThatCantBeRead(t *testing.T) {
	for _, at := range []string{"nowhere", "after the mark", "after the store"} {
		world := newTestNetworkEraseWorldOn(t, func(backend *osStoreBackend) SidecarStoreBackend {
			return &testLogoutCutBackend{osStoreBackend: backend, at: at}
		})
		world.installAuthority(t, nil)
		setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown})
		if err := world.sidecar.LogoutWith(t.Context(), testLogoutKeeps); (err == nil) != (at == "nowhere") {
			t.Fatalf("%s: %v", at, err)
		}
		for range 2 {
			instance := world.reopen(t, nil)
			world.assertStoresAlone(t, true)
			if kept := instance.KeptStorage(); len(instance.Networks()) != 0 || len(kept) != 1 || kept[0].NetworkId != world.networkId || kept[0].ByteCount != world.storesByteCount(t) {
				t.Fatalf("%s: the next start has %v and keeps %+v", at, instance.Networks(), kept)
			}
		}
	}

	world := newTestNetworkEraseWorld(t)
	world.installAuthority(t, nil)
	setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown})
	if err := world.sidecar.LogoutWith(t.Context(), testLogoutKeeps); err != nil {
		t.Fatal(err)
	}
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if kept := world.sidecar.KeptStorage(); len(kept) != 0 || !world.exists(t, world.own[1]) {
		t.Fatalf("back in the network: %+v", kept)
	}
	if err := world.sidecar.DeleteKeptStorage(t.Context(), world.networkId, SidecarActConfirmed, false); !errors.Is(err, ErrSidecarNoKeptStorage) || !world.exists(t, world.own[1]) {
		t.Fatalf("deleting the storage of a network this device is in: %v", err)
	}
}

// Deleting kept storage is the person's own act for the network they name. One that fails is finished by the next start.
// A deleted account's erase takes it as well.
func TestKeptStorageGoesOnlyByThePersonsAct(t *testing.T) {
	for _, c := range []struct {
		name string
		at   string
		act  func(world *testNetworkEraseWorld) error
	}{
		{name: "deleted", act: func(world *testNetworkEraseWorld) error {
			return world.sidecar.DeleteKeptStorage(t.Context(), world.networkId, SidecarActConfirmed, false)
		}},
		{name: "failed", at: "at the kept store", act: func(world *testNetworkEraseWorld) error {
			return world.sidecar.DeleteKeptStorage(t.Context(), world.networkId, SidecarActConfirmed, false)
		}},
		{name: "its account deleted with the app closed", act: func(world *testNetworkEraseWorld) error {
			world.reopen(t, nil).Close()
			return EraseSidecarState(t.Context(), &SidecarInstanceArgs{Backend: world.instance.backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()},
				t.TempDir(), world.networkId, SidecarSignIn{}, SidecarActConfirmed)
		}},
		{name: "its account deleted", act: func(world *testNetworkEraseWorld) error {
			return world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false)
		}},
	} {
		world := newTestNetworkEraseWorldOn(t, func(backend *osStoreBackend) SidecarStoreBackend {
			return &testLogoutCutBackend{osStoreBackend: backend, at: c.at}
		})
		world.installAuthority(t, nil)
		setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown})
		if err := world.sidecar.LogoutWith(t.Context(), testLogoutKeeps); err != nil {
			t.Fatal(err)
		}
		for _, refused := range []struct {
			networkId Id
			origin    SidecarActOrigin
			harness   bool
			want      error
		}{
			{networkId: world.networkId, origin: SidecarActUnconfirmed, want: ErrSidecarActMode},
			{networkId: world.networkId, origin: SidecarActConfirmed, harness: true, want: ErrSidecarActMode},
			{networkId: NewId(), origin: SidecarActConfirmed, want: ErrSidecarNoKeptStorage},
		} {
			if err := world.sidecar.DeleteKeptStorage(t.Context(), refused.networkId, refused.origin, refused.harness); !errors.Is(err, refused.want) {
				t.Errorf("%s: %+v: %v", c.name, refused, err)
			}
		}
		world.assertStoresAlone(t, true)
		if err := c.act(world); (err != nil) != (c.at != "") {
			t.Fatalf("%s: %v", c.name, err)
		}
		world.assertStoresAlone(t, c.at != "")
		instance := world.reopen(t, nil)
		world.assertOwn(t, false)
		if len(instance.currentDocument().LeftStores) != 0 {
			t.Errorf("%s: the note outlived the storage", c.name)
		}
	}
}

// Stores on a file system of the host's own, as a browser's: a start of the instance can't reach them, and the first
// Sidecar there removes the ones that were going. It touches none that is kept, none of a network this device is still
// in, and none that nothing was said of.
func TestTheHostsOwnStoresGoWithTheNextSidecar(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	going, kept, other := NewId(), NewId(), NewId()
	directory := t.TempDir()
	disk, err := NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	stores := func() []string {
		names, err := disk.(StorageFsStores).StorageRoots()
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(names)
		return names
	}
	want := []string{}
	for _, networkId := range []Id{going, kept, other, testNetworkId} {
		name := StorageStoreDirectoryName(networkId, nil)
		if err := os.MkdirAll(filepath.Join(directory, name, "seg"), 0o700); err != nil {
			t.Fatal(err)
		}
		if networkId != going {
			want = append(want, name)
		}
	}
	slices.Sort(want)
	for _, networkId := range []Id{going, kept, testNetworkId} {
		if err := instance.leaveStores(networkId, networkId == kept, true); err != nil {
			t.Fatal(err)
		}
	}
	instance.resumeLeftStores(nil)
	if names := stores(); len(names) != 4 {
		t.Fatalf("the instance's own start left %v", names)
	}
	sidecar := newTestStorageSidecar(t, instance, NewId())
	for range 2 {
		sidecarStorageComponentFor(sidecar, &SidecarSettings{Connect: &SidecarConnectSettings{StorageFs: disk}})
		if names := stores(); !slices.Equal(names, want) {
			t.Fatalf("the stores left are %v, want %v", names, want)
		}
	}
	if document := instance.currentDocument(); 0 <= document.leftStoresIndex(going) || document.leftStoresIndex(kept) < 0 {
		t.Errorf("the notes are %+v", document.LeftStores)
	}
}

// api ending the session is no act of the person's: the store and the keys stay, at a restart too, and the next sign-in
// on the device finds the store.
func TestAnEndedSessionTakesNoStore(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	manager := world.sidecar.runningGeneration().tokenManager.Load()
	reason := manager.refusedReason(&SidecarApiError{Status: http.StatusUnauthorized, Code: SidecarApiCodeSessionRevoked})
	if reason != SidecarReasonSessionEnded {
		t.Fatalf("session_revoked reads %s", reason)
	}
	manager.end(reason)
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool {
		return status.State == SidecarStateUnenrolled && status.Reason == SidecarReasonSessionEnded
	})
	world.assertOwn(t, true)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if identity := world.sidecar.Identity(); identity == nil || identity.NetworkId != world.networkId {
		t.Fatalf("the next sign-in is in %+v", identity)
	}
	world.assertOwn(t, true)
	instance := world.reopen(t, nil)
	world.assertOwn(t, true)
	if len(instance.Networks()) != 1 {
		t.Fatal("a restart dropped the network")
	}
}

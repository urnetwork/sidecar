//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

// What a sign-out does with the store this device holds (storage_logout.go, identity_logout.go; owner decision 1187):
// who counts as another user of it, which directories can't be read, that a refusal changes nothing, that a sign-out cut
// short anywhere is finished by the next start, and that a session api ended takes nothing. Synthetic values only.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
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
	return storageLogoutOf(state, acl, []Id{self.owner.sidecarId})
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

// After a start over the store's log names the old device, which nobody can remove while its keys are only kept here, and
// not the new one yet. The two are one device: the store is its own, with what goes named, and only a third counts.
func TestASignOutCountsTheOldDeviceItKeepsAsItself(t *testing.T) {
	net := newTestConfigNet(t)
	net.createGeneralRepo("files")
	newId := testConfigId("replacement")
	read := func(ownIds ...Id) *SidecarLogoutStorage {
		t.Helper()
		acl, err := net.log.State().Acl()
		if err != nil {
			t.Fatal(err)
		}
		return storageLogoutOf(net.log.State(), acl, ownIds)
	}
	if held := read(net.owner.sidecarId, newId); held.State != SidecarLogoutStorageOwn || held.FolderCount != 1 || len(held.Others) != 0 {
		t.Fatalf("with the old device kept here: %+v", held)
	}
	if held := read(newId); held.State != SidecarLogoutStorageShared || len(held.Others) != 1 || held.Others[0].SidecarId != net.owner.sidecarId {
		t.Fatalf("with that device elsewhere: %+v", held)
	}
	away := net.device("away", net.ownerMemberId)
	net.admitDevice(net.owner, away, 0)
	held := read(net.owner.sidecarId, newId)
	if want := []SidecarLogoutOther{{SidecarId: away.sidecarId, MemberId: net.ownerMemberId, Mine: true}}; held.State != SidecarLogoutStorageShared ||
		!slices.Equal(held.Others, want) {
		t.Fatalf("with a third device: %+v", held)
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
		// store/ is there and doesn't list
		unlisted bool
		want     SidecarLogoutStorageState
	}{
		{name: "no store", engines: true, want: SidecarLogoutStorageNone},
		{name: "a store not begun", engines: true, directories: []string{""}, want: SidecarLogoutStorageNone},
		{name: "a move's second store", engines: true, directories: []string{"", "-0011223344556677"}, want: SidecarLogoutStorageUnknown},
		{name: "a second store alone", engines: true, directories: []string{"-0011223344556677"}, want: SidecarLogoutStorageUnknown},
		{name: "no engines to read it", directories: []string{""}, want: SidecarLogoutStorageUnknown},
		{name: "stores that don't list", engines: true, unlisted: true, want: SidecarLogoutStorageUnknown},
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
		allow := func() {}
		if tree := filepath.Join(directory, storeTreeName); c.unlisted && runtime.GOOS == "windows" {
			// Windows says of a file in the directory's place that nothing is there
			if err := os.Mkdir(tree, 0o700); err != nil {
				t.Fatal(err)
			}
			allow = denyTestDirectory(t, tree)
		} else if c.unlisted {
			// a file in the directory's place
			if err := os.WriteFile(tree, nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		held, err := component.logoutStorage(t.Context(), testNetworkId)
		allow()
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

func (self *testLogoutCutBackend) eraseNetworkStores(networkId Id, inUse []Id) error {
	if self.at == "at the kept store" {
		return ErrSidecarStoreFailed
	}
	return self.osStoreBackend.eraseNetworkStores(networkId, inUse)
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
	// the first sign-out's entry stands in the log, which is what says that the refused client is gone
	installTestRevocationAuthority(t, again, again.currentIdentity().SidecarId, testAdmissionRow(again.currentIdentity().SidecarId, 12))
	byJwt, err := loadSidecarByJwt(again.currentCoreSecrets())
	if err != nil {
		t.Fatal(err)
	}
	func() {
		world.api.stateLock.Lock()
		defer world.api.stateLock.Unlock()
		world.api.removeRefusal, world.api.goneBearers = nil, map[string]bool{byJwt: true}
	}()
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

// Stops at one write of sidecar.json, which never comes, as a kill before it does.
type testStateWriteCutBackend struct {
	*osStoreBackend
	// the writes that still go through
	writes int
}

type testStateWriteCutFile struct {
	SidecarStoreBackendFile
	backend *testStateWriteCutBackend
}

func (self *testStateWriteCutBackend) CreateTemp() (SidecarStoreBackendFile, error) {
	file, err := self.osStoreBackend.CreateTemp()
	if err != nil {
		return nil, err
	}
	return &testStateWriteCutFile{SidecarStoreBackendFile: file, backend: self}, nil
}

func (self *testStateWriteCutFile) Rename(path string) error {
	if path == stateJsonPath {
		if self.backend.writes <= 0 {
			return ErrSidecarStoreFailed
		}
		self.backend.writes -= 1
	}
	return self.SidecarStoreBackendFile.Rename(path)
}

// An erase of the account whose storage a sign-out had left stops before any one of its writes. The next start then
// lists that storage as before or has taken it: it never stands here with nothing that names it.
func TestAnEraseCutShortNeverHidesKeptStorage(t *testing.T) {
	for _, closed := range []bool{false, true} {
		for writes := 0; ; writes += 1 {
			cut := &testStateWriteCutBackend{writes: 1 << 20}
			world := newTestNetworkEraseWorldOn(t, func(backend *osStoreBackend) SidecarStoreBackend {
				cut.osStoreBackend = backend
				return cut
			})
			world.installAuthority(t, nil)
			setTestLogoutStorage(t, &SidecarLogoutStorage{State: SidecarLogoutStorageUnknown})
			if err := world.sidecar.LogoutWith(t.Context(), testLogoutKeeps); err != nil {
				t.Fatal(err)
			}
			var err error
			if closed {
				world.reopen(t, nil).Close()
				err = EraseSidecarState(t.Context(), &SidecarInstanceArgs{Backend: &testStateWriteCutBackend{osStoreBackend: cut.osStoreBackend, writes: writes},
					KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()}, t.TempDir(), world.networkId, SidecarSignIn{}, SidecarActConfirmed)
			} else {
				cut.writes = writes
				err = world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false)
			}
			if err != nil && !errors.Is(err, ErrSidecarStoreFailed) {
				t.Fatal(err)
			}
			kept := world.reopen(t, nil).KeptStorage()
			if stands := world.exists(t, world.own[1]); stands != (len(kept) == 1) {
				t.Fatalf("closed %t, stopped after %d writes: the storage stands %t, and the next start keeps %+v", closed, writes, stands, kept)
			}
			if err == nil {
				if writes == 0 || len(kept) != 0 {
					t.Fatalf("closed %t: done after %d writes, keeping %+v", closed, writes, kept)
				}
				break
			}
		}
	}
}

// A host's file system that lists none of its stores, as a browser's whose private files can't be read just now.
type testUnlistedStores struct {
	StorageFs
	t *testing.T
}

func (self *testUnlistedStores) StorageRoots() ([]string, error) {
	return nil, nil
}

func (self *testUnlistedStores) RemoveStorageRoot(directory string) error {
	self.t.Errorf("%s was removed", directory)
	return nil
}

// A store that is open here is here, whatever the listing says: none is said only once none is open either.
func TestASignOutCantTakeAnOpenStoreThatIsntListed(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	thisId := NewId()
	sidecar := newTestStorageSidecar(t, instance, thisId)
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.LastMode, record.LastHolderId = string(StorageModeIsland), &thisId
	}); err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, sidecar, true)
	component.fs = &testUnlistedStores{StorageFs: component.fs, t: t}
	component.Opened(&SidecarStoreEnv{NetworkId: testNetworkId, Log: sidecar.log})
	if component.Service() == nil {
		t.Fatal("the island did not open")
	}
	if held, err := component.logoutStorage(t.Context(), testNetworkId); err != nil || held.State != SidecarLogoutStorageUnknown {
		t.Fatalf("an open store that isn't listed: %+v, %v", held, err)
	}
	component.Locked()
	if held, err := component.logoutStorage(t.Context(), testNetworkId); err != nil || held.State != SidecarLogoutStorageNone {
		t.Fatalf("no store listed and none open: %+v, %v", held, err)
	}
}

// A host's file system one of whose stores something still has open.
type testHeldStorageRoot struct {
	StorageFsStores
	StorageFs
	name string
}

func (self *testHeldStorageRoot) RemoveStorageRoot(directory string) error {
	if directory == self.name {
		return ErrStorageHeld
	}
	return self.StorageFsStores.RemoveStorageRoot(directory)
}

// A browser keeps the files of an export or a takeout beside the stores while its page takes them. They are nobody's
// storage: a sign-out isn't told of a move for them, and removes them with the stores.
func TestASignOutTakesTheFilesThatWaitForAPage(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	directory := t.TempDir()
	disk, err := NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	component := newTestStorageComponent(t, newTestStorageSidecar(t, instance, NewId()), true)
	component.fs = disk
	network := testNetworkId.String()
	for _, name := range []string{network + StorageExportRoomSuffix, network + StorageTakeoutRoomSuffix + NewId().String()} {
		if err := os.MkdirAll(filepath.Join(directory, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if held, err := component.logoutStorage(t.Context(), testNetworkId); err != nil || held.State != SidecarLogoutStorageNone || held.Moving {
			t.Errorf("%s: %+v, %v", name, held, err)
		}
	}
	// a store of no device here still counts, and a move's second one, and a name that nobody knows
	for _, name := range []string{storePlaceName(testNetworkId, NewId()), StorageStoreDirectoryName(testNetworkId, make([]byte, 32)), network + "-later"} {
		if err := os.MkdirAll(filepath.Join(directory, name), 0o700); err != nil {
			t.Fatal(err)
		}
		if held, err := component.logoutStorage(t.Context(), testNetworkId); err != nil || held.State != SidecarLogoutStorageUnknown || !held.Moving {
			t.Errorf("%s: %+v, %v", name, held, err)
		}
		if err := os.Remove(filepath.Join(directory, name)); err != nil {
			t.Fatal(err)
		}
	}
	// one that is still open keeps no other here
	component.fs = &testHeldStorageRoot{StorageFsStores: disk.(StorageFsStores), StorageFs: disk, name: network + StorageExportRoomSuffix}
	if err := component.removeStoresElsewhere()(testNetworkId, nil); !errors.Is(err, ErrStorageHeld) {
		t.Errorf("a store that is open: %v", err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 1 || entries[0].Name() != network+StorageExportRoomSuffix {
		t.Errorf("beside the open one stay %v, %v", entries, err)
	}
	component.fs = disk
	if err := component.removeStoresElsewhere()(testNetworkId, nil); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
		t.Errorf("left %v, %v", entries, err)
	}
}

// A store that a device deletes takes its directory with it: the copy of an export that the person looked at, a restore given
// up, or a full copy they no longer want. One that stayed would be a second store that can't be read, and no sign-out and no
// ur uninstall --purge would take this device out any more.
func TestASignOutFindsNothingOfADeletedStore(t *testing.T) {
	for _, c := range []struct {
		name string
		// the stores are on a file system of the host's own, else under the instance's directory
		own bool
	}{
		{name: "under the instance's directory"},
		{name: "on the host's own file system", own: true},
	} {
		backend, directory := newTestOsBackend(t)
		instance := newInstanceOn(t, backend, newFakeKeyStore())
		if err := instance.Unlock(nil); err != nil {
			t.Fatal(err)
		}
		enrollTestNetwork(t, instance, testNetworkId)
		component := newTestStorageComponent(t, newTestStorageSidecar(t, instance, NewId()), true)
		component.fs, directory = nil, filepath.Join(directory, storeTreeName)
		if c.own {
			directory = t.TempDir()
			disk, err := NewStorageOsFs(directory)
			if err != nil {
				t.Fatal(err)
			}
			component.fs = disk
		}
		storageFs, err := component.storesFs()
		if err != nil {
			t.Fatal(err)
		}
		name := StorageStoreDirectoryName(testNetworkId, storageBackCopyMark(NewId()))
		root, err := storageFs.OpenStorageRoot(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := root.MakeDirectory("objects"); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{storageFormatName, "objects/one"} {
			created, err := root.CreateFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := created.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := root.Close(); err != nil {
			t.Fatal(err)
		}
		if held, err := component.logoutStorage(t.Context(), testNetworkId); err != nil || held.State != SidecarLogoutStorageUnknown {
			t.Errorf("%s: a second store: %+v, %v", c.name, held, err)
		}
		// again too, as after a kill between the deletion and its record
		for i := range 2 {
			if err := removeStorageStore(t.Context(), storageFs, name); err != nil {
				t.Fatalf("%s: delete it, time %d: %v", c.name, i+1, err)
			}
			if held, err := component.logoutStorage(t.Context(), testNetworkId); err != nil || held.State != SidecarLogoutStorageNone || held.Moving {
				t.Errorf("%s: deleted %d times, a sign-out reads %+v, %v", c.name, i+1, held, err)
			}
			if entries, err := os.ReadDir(directory); err != nil || len(entries) != 0 {
				t.Errorf("%s: deleted %d times, there is still %v, %v", c.name, i+1, entries, err)
			}
		}
	}
}

// Stores on a file system of the host's own, as a browser's: a start of the instance can't reach them, and the first
// Sidecar there removes the ones that were going. It touches none that is kept, none of a network this device is still
// in or waits to join again, and none that nothing was said of.
func TestTheHostsOwnStoresGoWithTheNextSidecar(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	going, kept, other, waiting := NewId(), NewId(), NewId(), NewId()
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
	for _, networkId := range []Id{going, kept, other, waiting, testNetworkId} {
		name := StorageStoreDirectoryName(networkId, nil)
		if err := os.MkdirAll(filepath.Join(directory, name, "seg"), 0o700); err != nil {
			t.Fatal(err)
		}
		if networkId != going {
			want = append(want, name)
		}
	}
	slices.Sort(want)
	func() {
		instance.operationLock.Lock()
		defer instance.operationLock.Unlock()
		if err := instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
			for _, networkId := range []Id{going, kept, waiting, testNetworkId} {
				document.leaveStores(networkId, networkId == kept, true, instance.now())
			}
			document.RetainedNetworks = append(document.RetainedNetworks, sidecarRetainedNetwork{NetworkId: waiting, OldSidecarId: NewId()})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}()
	instance.resumeLeftStores(nil)
	if names := stores(); len(names) != 5 {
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

// The store a device left stays open here as its move's source, after the move too. A sign-out reads it through that
// opening, and once every repo has moved the store is nobody's: it goes unasked, with a vault of the app's that nothing was
// saved in, which no move takes. One that anything was saved in is still here alone. Until the move is finished no sign-out
// goes on, and it names the move.
func TestASignOutReadsTheStoreThatStaysOpenAsItsMovesSource(t *testing.T) {
	ctx := t.Context()
	net := newStorageJoinTestNet(t, "network of the move", "the device that moved")
	notesId, vaultId := net.createGeneralRepo("notes"), NewId()
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{
		Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT,
	})
	thisId, holderId := net.owner.sidecarId, NewId()
	// no limits are read, so the mode is the recorded one
	sidecar := newStorageJoinTestDeviceWith(t, net.networkId, net.owner, nil).sidecar
	setTestStorageMode(t, sidecar, StorageModeIsland, thisId)
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	open := func() { component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: sidecar.log}) }
	open()
	island := component.Service()
	if island == nil {
		t.Fatal("the island did not open")
	}
	written := map[string][]byte{ConfigEntryKey(net.networkId, 0): net.signedGenesis}
	for digest, rows := range net.source.rows {
		written[ConfigRowsKey(net.networkId, digest[:])] = rows
	}
	for i, entry := range net.entries {
		written[ConfigEntryKey(net.networkId, uint64(i)+1)] = entry
	}
	for key, body := range written {
		if err := island.ConfigSequencer().putImmutable(ctx, net.networkId, key, body); err != nil {
			t.Fatal(err)
		}
	}
	reads := func(when string, want SidecarLogoutStorage) {
		t.Helper()
		held, err := component.logoutStorage(ctx, net.networkId)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if held.State != want.State || held.Moving != want.Moving || held.FolderCount != want.FolderCount || held.VaultCount != want.VaultCount {
			t.Errorf("%s a sign-out reads %+v", when, held)
		}
	}
	reads("while it is in use", SidecarLogoutStorage{State: SidecarLogoutStorageOwn, FolderCount: 1, VaultCount: 1})

	source := StorageStoreRef{Mode: StorageModeIsland, HolderId: &thisId, GenesisSha256: storageJoinTestGenesis(net)}
	migration, err := sidecar.StorageMigrations().Propose(ctx, &StorageMigrationProposal{
		MigrationId: NewId(), Reason: SidecarMigrationDesignated, Source: source,
		Destinations: []StorageStoreRef{{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: bytes.Repeat([]byte{2}, 32)}},
		Repos:        []*SidecarMigrationRepo{{RepoId: notesId, Admin: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	setTestStorageMode(t, sidecar, StorageModeNetwork, holderId)
	component.reconcile()
	requireSource := func(want bool) {
		t.Helper()
		if inUse, asSource := component.Service() != nil, component.sourceService(source) != nil; inUse || asSource != want {
			t.Fatalf("the island is open as the store in use: %t, as the move's source: %t", inUse, asSource)
		}
	}
	requireSource(true)
	moving := SidecarLogoutStorage{State: SidecarLogoutStorageUnknown, Moving: true}
	none := SidecarLogoutStorage{State: SidecarLogoutStorageNone}
	reads("before the move", moving)
	component.Locked()
	requireSource(false)
	reads("before the move, with no store open", moving)
	open()
	requireSource(true)

	migration.State, migration.Repos[0].Step = SidecarMigrationDone, SidecarMigrationStepFreed
	if err := sidecar.StorageMigrations().save(migration); err != nil {
		t.Fatal(err)
	}
	reads("after the move", none)
	component.Locked()
	requireSource(false)
	reads("after the move, with no store open", none)
	open()
	requireSource(true)

	cluster, err := component.sourceService(source).Backend().BlobStore().Cluster(StorageMetadataClusterId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cluster.PutIfNoneMatch(ctx, storageExportHeadKeyPrefix+EvsKeyId(vaultId)+"/"+EvsKeyId(NewId()), []byte("a login's head"), nil); err != nil {
		t.Fatal(err)
	}
	reads("with a login that is only here", SidecarLogoutStorage{State: SidecarLogoutStorageOwn, FolderCount: 1, VaultCount: 1})
}

// A device that took the network's storage has it in a directory of its own for good, which is no move's leftover: a
// sign-out names whom it would leave without it, and is refused. Until the storage's log is there it is being moved, and
// beside a store of no device here nothing can be said.
func TestASignOutReadsTheStoreThatAMoveBroughtHere(t *testing.T) {
	ctx := t.Context()
	across := newStorageAcrossTestNet(t)
	net, taker := across.net, across.next
	sidecar := newStorageJoinTestDevice(t, net.networkId, taker).sidecar
	setTestStorageMode(t, sidecar, StorageModeNetwork, taker.sidecarId)
	sidecar.setStorageHolderSource(func() (*Id, string, bool) { return &taker.sidecarId, "", true })
	component, directory := newTestStorageComponent(t, sidecar, false), t.TempDir()
	disk, err := NewStorageOsFs(directory)
	if err != nil {
		t.Fatal(err)
	}
	component.fs = disk
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	from, here := storageStateStoreRef(across.store(across.holder)), storageStateStoreRef(across.store(taker))
	update := func(change func(record *StorageStateRecord)) {
		t.Helper()
		if err := sidecar.updateStorageStateRecord(change); err != nil {
			t.Fatal(err)
		}
	}
	open := func() *StorageService {
		t.Helper()
		component.Locked()
		component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: sidecar.log})
		service := component.Service()
		if service == nil || service.Directory() != StorageStoreDirectoryName(net.networkId, here.GenesisSha256) {
			t.Fatalf("the store that arrives is open: %t, %v", service != nil, component.openErr)
		}
		return service
	}
	reads := func(when string, want SidecarLogoutStorageState, moving bool) *SidecarLogoutStorage {
		t.Helper()
		held, err := component.logoutStorage(ctx, net.networkId)
		if err != nil || held.State != want || held.Moving != moving {
			t.Fatalf("%s a sign-out reads %+v, %v", when, held, err)
		}
		return held
	}
	// as storageWholeAcross opens the store: the move first, whose end alone ends the arrival
	update(func(record *StorageStateRecord) { record.StoreInUse = &from })
	if err := sidecar.BeginStoreMoveDurably(); err != nil {
		t.Fatal(err)
	}
	update(func(record *StorageStateRecord) {
		record.StoreArriving, record.StoreHere, record.StoresBeside = &here, true, [][]byte{bytes.Clone(here.GenesisSha256)}
	})
	service := open()
	reads("before its log is there", SidecarLogoutStorageUnknown, true)
	written := map[string][]byte{ConfigEntryKey(net.networkId, 0): net.signedGenesis}
	for digest, rows := range net.source.rows {
		written[ConfigRowsKey(net.networkId, digest[:])] = rows
	}
	for i, entry := range net.entries {
		written[ConfigEntryKey(net.networkId, uint64(i)+1)] = entry
	}
	for key, body := range written {
		if err := service.ConfigSequencer().putImmutable(ctx, net.networkId, key, body); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sidecar.CompleteStoreMoveTo(across.store(taker)); err != nil {
		t.Fatal(err)
	}
	open()
	held := reads("once it is there", SidecarLogoutStorageShared, false)
	if !slices.ContainsFunc(held.Others, func(other SidecarLogoutOther) bool { return other.SidecarId == across.holder.sidecarId }) {
		t.Errorf("a sign-out names %+v, not the device that had the storage before", held.Others)
	}
	if err := held.refusal(testLogoutKeeps); !errors.Is(err, ErrSidecarLogoutStorageShared) {
		t.Errorf("a yes to leaving it here takes everybody's storage away: %v", err)
	}
	if err := os.Mkdir(filepath.Join(directory, storePlaceName(net.networkId, NewId())), 0o700); err != nil {
		t.Fatal(err)
	}
	reads("beside a store of no device here", SidecarLogoutStorageUnknown, true)
}

// The storage of a network that moves whole keeps its log, so the store that it left and the one that it came to have one
// Genesis. Storage that came to this device, from our servers or from another device, is here, and so is storage that went
// away and came back: a sign-out names what it holds and whom it leaves without it, and takes nothing unasked.
func TestASignOutReadsTheStoreThatCameHomeAsInUse(t *testing.T) {
	ctx := t.Context()
	net := newStorageJoinTestNet(t, "network that came home", "the device that holds it")
	notesId, thisId, holderId := net.createGeneralRepo("notes"), net.owner.sidecarId, NewId()
	sidecar := newStorageJoinTestDeviceWith(t, net.networkId, net.owner, nil).sidecar
	setTestStorageMode(t, sidecar, StorageModeIsland, thisId)
	component := newTestStorageComponent(t, sidecar, false)
	sidecar.leg = &sidecarConnectLeg{sidecar: sidecar, components: []SidecarComponent{component}}
	component.Opened(&SidecarStoreEnv{NetworkId: net.networkId, Log: sidecar.log})
	service := component.Service()
	if service == nil {
		t.Fatal("the store did not open")
	}
	written := map[string][]byte{ConfigEntryKey(net.networkId, 0): net.signedGenesis}
	for digest, rows := range net.source.rows {
		written[ConfigRowsKey(net.networkId, digest[:])] = rows
	}
	for i, entry := range net.entries {
		written[ConfigEntryKey(net.networkId, uint64(i)+1)] = entry
	}
	for key, body := range written {
		if err := service.ConfigSequencer().putImmutable(ctx, net.networkId, key, body); err != nil {
			t.Fatal(err)
		}
	}
	reads := func(when string, want SidecarLogoutStorageState) {
		t.Helper()
		held, err := component.logoutStorage(ctx, net.networkId)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if held.State != want || want == SidecarLogoutStorageOwn && held.FolderCount != 1 {
			t.Errorf("%s a sign-out reads %+v", when, held)
		}
	}
	genesis := storageJoinTestGenesis(net)
	hosted := StorageStoreRef{Mode: StorageModeHosted, GenesisSha256: genesis}
	here := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &thisId, GenesisSha256: genesis}
	there := StorageStoreRef{Mode: StorageModeNetwork, HolderId: &holderId, GenesisSha256: genesis}
	for _, move := range []struct {
		when string
		from StorageStoreRef
		to   StorageStoreRef
		want SidecarLogoutStorageState
	}{
		{when: "once it came from our servers", from: hosted, to: here, want: SidecarLogoutStorageOwn},
		{when: "once it went to another device", from: here, to: there, want: SidecarLogoutStorageNone},
		{when: "once it came back from there", from: there, to: here, want: SidecarLogoutStorageOwn},
		{when: "once it went to our servers", from: here, to: hosted, want: SidecarLogoutStorageNone},
	} {
		migration := &SidecarMigration{
			MigrationId: NewId(), Whole: true, State: SidecarMigrationDone, Source: move.from, Destination: &move.to,
			Repos: []*SidecarMigrationRepo{{RepoId: notesId, Step: SidecarMigrationStepFreed}},
		}
		if err := sidecar.StorageMigrations().save(migration); err != nil {
			t.Fatal(err)
		}
		reads(move.when, move.want)
	}

	// home once more: from the change-over on our servers are closed to everybody, and the network's log is here alone
	home := &SidecarMigration{
		MigrationId: NewId(), Whole: true, State: SidecarMigrationRunning, Source: hosted, Destination: &here,
		Home:  &SidecarMigrationHome{Direction: StorageHomeFromServers, Stage: StorageHomeStageFetch},
		Repos: []*SidecarMigrationRepo{{RepoId: notesId, Step: SidecarMigrationStepInventoried}},
	}
	for _, step := range []struct {
		when   string
		change func()
	}{
		{when: "from the change-over on", change: func() { home.Home.Stage, home.Home.Committed = StorageHomeStageArrive, true }},
		{when: "once its log is here", change: func() { home.LogHandedOver = true }},
		{when: "while a folder is on its way", change: func() { home.Repos[0].Step = SidecarMigrationStepCopied }},
		{when: "once the folder is here", change: func() { home.Repos[0].Step = SidecarMigrationStepVerified }},
	} {
		step.change()
		if err := sidecar.StorageMigrations().save(home); err != nil {
			t.Fatal(err)
		}
		reads(step.when, SidecarLogoutStorageOwn)
	}
}

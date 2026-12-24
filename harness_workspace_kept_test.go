//go:build !ios_extension && !sidecar_http && !js

// Work that isn't saved outlives everything but an act the person confirmed on this device (DESIGN-COMPUTE §7.5; owner
// decision 1177).

package sidecar

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A Harness of a device that is in two networks, over the state of its own installation.
func newTestHarnessDeviceStarts(t *testing.T) (*testHarnessStarts, *SidecarInstance) {
	t.Helper()
	instance := newInstanceOn(t, NewSidecarMemoryBackend(), newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	return newTestHarnessStartsOn(t, instance, testNetworkId), instance
}

func newTestHarnessStartsOn(t *testing.T, instance *SidecarInstance, networkId Id) *testHarnessStarts {
	starts := newTestHarnessStarts(t)
	starts.device = &Sidecar{instance: instance, networkId: &networkId, log: NewNoopLogger()}
	return starts
}

// A start of the installation in networkId beside starts: its Harness, once it took up what is open there.
func (self *testHarnessStarts) nextIn(instance *SidecarInstance, networkId Id) *Harness {
	self.t.Helper()
	other := newTestHarnessStartsOn(self.t, instance, networkId)
	other.parent = self.parent
	other.first(newHarnessTestWorld(self.t, nil, nil, other.args()))
	harness, _, err := other.next()
	if err != nil {
		self.t.Fatal(err)
	}
	return harness
}

// Another device removes this one from the network. The session is over here, and its folder stays with the commit it
// hadn't pushed, also at the next start; a folder with nothing unsaved in it goes.
func TestHarnessRemovedDeviceKeepsUnsavedWork(t *testing.T) {
	starts := newTestHarnessStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	device.commitNote("Kept.\n", "Add the note")
	folder := starts.registered()[device.agent.Run().Id()]
	saved := starts.world.agent(t, &HarnessAgentSpec{Name: "saved"}).(*harnessAgent).workspace.folderName()

	starts.left = true
	starts.world.harness.Close()
	for range 2 {
		if !starts.stands(folder) || starts.stands(saved) || len(starts.registered()) != 0 {
			t.Fatalf("the unsaved folder stands: %v, the other: %v, registered: %v", starts.stands(folder), starts.stands(saved), starts.registered())
		}
		if _, reopened, err := starts.next(); err != nil || len(reopened) != 0 {
			t.Fatalf("reopened %d: %v", len(reopened), err)
		}
	}
	note, err := os.ReadFile(filepath.Join(starts.parent, folder, "work", "note.txt"))
	if err != nil || string(note) != "Kept.\n" {
		t.Errorf("the note: %q, %v", note, err)
	}
}

// The keys of one network are lost and the person starts over there. While they may take that back, its folders are as
// they were; after it, what isn't saved in them stays.
func TestHarnessStartOverKeepsUnsavedWork(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	starts := newTestHarnessStartsOn(t, instance, testNetworkId)
	owner := starts.device.workspaceOwners().owner
	unsaved, saved := starts.unsaved(owner), starts.leftover(owner)
	instance.Close()
	if err := backend.Remove(keychainWrapPath(testNetworkId)); err != nil {
		t.Fatal(err)
	}
	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if err := reopened.ConfirmNewNetworkDevice(testNetworkId, testEnrolledSignIn); err != nil {
		t.Fatal(err)
	}
	starts.nextIn(reopened, otherTestNetworkId)
	if starts.holdsItsCommit(unsaved); !starts.stands(saved) {
		t.Error("a folder went that comes back with the network")
	}

	if _, err := reopened.createKeychain(testNetworkId); err != nil {
		t.Fatal(err)
	}
	record := SidecarNetworkRecord{NetworkId: testNetworkId, ClientId: NewId(), SidecarId: NewId(), ConnectInstanceId: NewId(), Generation: 1}
	if err := reopened.commitNetworkRecord(record, false, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if now := (&Sidecar{instance: reopened, networkId: &testNetworkId, log: NewNoopLogger()}).workspaceOwners().owner; now.Network != owner.Network || now.Device == owner.Device {
		t.Fatalf("the new device is %+v, the lost one was %+v", now, owner)
	}
	starts.nextIn(reopened, testNetworkId)
	if starts.holdsItsCommit(unsaved); !starts.stands(saved) {
		t.Error("a folder went that comes back with the old device")
	}

	// the network let the new device in, so nothing comes back any more
	func() {
		reopened.operationLock.Lock()
		defer reopened.operationLock.Unlock()
		if err := reopened.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.dropRetained(testNetworkId)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}()
	starts.nextIn(reopened, testNetworkId)
	if starts.holdsItsCommit(unsaved); starts.stands(saved) {
		t.Error("a folder with nothing unsaved stayed after the start over")
	}
}

// Makes a lost installation a new one, as its start over will once it is built (D-CORE-15).
func testNewInstallation(t *testing.T, instance *SidecarInstance) {
	t.Helper()
	instance.operationLock.Lock()
	defer instance.operationLock.Unlock()
	instance.forgetWrap(unlockWrapPath)
	instanceId := NewId()
	for _, step := range []func() error{
		func() error { return instance.removeTreeWithLock(networkTreeName + "/") },
		func() error { return instance.backend.Remove(unlockWrapPath) },
		instance.keepFormerWorkspacesWithLock,
		func() error {
			return instance.editDocumentWithLock(func(document *sidecarStateDocument) error {
				document.InstanceId, document.MachineIdHash = instanceId, stateMachineIdHash(instanceId, instance.machineId)
				document.NetworkRecords = []SidecarNetworkRecord{}
				return nil
			})
		},
	} {
		if err := step(); err != nil {
			t.Fatal(err)
		}
	}
	instance.state.Set(SidecarInstanceLocked)
}

// The whole installation's keys are lost and the person confirms it as a new device: what its agents hadn't saved is
// still told to be theirs, and stays.
func TestHarnessNewDeviceKeepsUnsavedWork(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	starts := newTestHarnessStartsOn(t, instance, testNetworkId)
	owner := starts.device.workspaceOwners().owner
	unsaved, saved := starts.unsaved(owner), starts.leftover(owner)
	instance.Close()
	keyStore.lose()
	reopened := newInstanceOn(t, backend, keyStore)
	requireError(t, reopened.Unlock(nil), ErrSidecarKeystoreLost)
	testNewInstallation(t, reopened)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, reopened, otherTestNetworkId)
	owners := (&Sidecar{instance: reopened, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners()
	if owners.owner.Instance == owner.Instance || !owners.former[owner.Instance] {
		t.Fatalf("the installation is %+v, and was %+v", owners, owner)
	}
	starts.nextIn(reopened, otherTestNetworkId)
	if starts.holdsItsCommit(unsaved); starts.stands(saved) {
		t.Error("a folder with nothing unsaved stayed")
	}
}

// Fails where a sweep of this installation would take a folder that old left in the network, or look past it as somebody
// else's. instanceId is the installation as it was when that device worked here.
func requireWorkspaceKept(t *testing.T, instance *SidecarInstance, instanceId Id, old SidecarNetworkRecord) {
	t.Helper()
	name := func(id Id) string { return workspaceOwnerName(instanceId, id) }
	mark := &harnessFolderMark{harnessWorkspaceOwner: harnessWorkspaceOwner{Instance: name(Id{}), Network: name(old.NetworkId), Device: name(old.SidecarId)}}
	owners := (&Sidecar{instance: instance, networkId: &old.NetworkId, log: NewNoopLogger()}).workspaceOwners()
	fate := (&harnessFolderSweep{owners: owners}).fate(mark)
	if owners.owner.Instance != mark.Instance || fate != harnessFolderMayBeOpen && !owners.kept[mark.Device] || fate == harnessFolderErased {
		t.Errorf("a folder of the old device has the fate %d for %+v", fate, owners)
	}
}

// A context that ends once it was asked a number of times.
type testCutContext struct {
	context.Context
	asks int
}

func (self *testCutContext) Err() error {
	if self.asks -= 1; self.asks < 0 {
		return context.Canceled
	}
	return nil
}

// A sign-out takes every folder of the network with it, saved or not, and one that is killed after its first folder is
// finished by the next start, whichever network that is of and before any session opens. A session that was open doesn't
// come back in between, and another network's folders stay.
func TestHarnessSignOutTakesEveryFolder(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	device.commitNote("Goes.\n", "Add the note")
	folder := starts.registered()[device.agent.Run().Id()]
	owner := starts.device.workspaceOwners().owner
	other := (&Sidecar{instance: instance, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	theirs := starts.unsaved(other)
	mine := []string{starts.unsaved(owner), starts.unsaved(owner), folder}
	count := func() int {
		standing := 0
		for _, name := range mine {
			if starts.stands(name) {
				standing += 1
			}
		}
		return standing
	}

	// killed after the first folder: the network's keys and its record still stand
	if err := instance.eraseWorkspaces(testNetworkId); err != nil {
		t.Fatal(err)
	}
	starts.kill(starts.world.harness)
	starts.world.harness.sweepWorkspacesOf(&testCutContext{Context: t.Context(), asks: 1}, true)
	if standing := count(); standing != 2 {
		t.Fatalf("%d folders stand after the cut", standing)
	}
	harness, reopened, err := starts.next()
	if err != nil || len(reopened) != 0 || !harness.leftNetwork() || len(starts.registered()) != 0 {
		t.Fatalf("reopened %d after a sign-out that was cut short: %v", len(reopened), err)
	}
	if standing := count(); standing != 0 {
		t.Errorf("%d folders stand after the next start", standing)
	}
	starts.holdsItsCommit(theirs)

	// the network's own state is gone too, and only the other network's Harness is ever made
	late := starts.unsaved(owner)
	if err := instance.forgetNetwork(testNetworkId); err != nil {
		t.Fatal(err)
	}
	beside := newTestHarnessStartsOn(t, instance, otherTestNetworkId)
	beside.parent = starts.parent
	newHarnessTestWorld(t, nil, nil, beside.args()).harness.sweepWorkspacesOf(t.Context(), true)
	if starts.stands(late) {
		t.Error("a folder of the network signed out of stayed")
	}
	starts.holdsItsCommit(theirs)
}

// The control: nothing cuts the sign-out short. The open session closes, and its folder goes with the commit it hadn't
// pushed; a later enrollment in the same network has nothing of it, and loses none of its own.
func TestHarnessSignOutTakesAnOpenSession(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	device.commitNote("Goes.\n", "Add the note")
	folder := starts.registered()[device.agent.Run().Id()]
	if err := instance.eraseWorkspaces(testNetworkId); err != nil {
		t.Fatal(err)
	}
	starts.device.networkId = nil
	starts.world.harness.Close()
	if err := instance.forgetNetwork(testNetworkId); err != nil {
		t.Fatal(err)
	}
	if starts.stands(folder) || starts.stands(folder+harnessWorkspaceLockSuffix) || len(starts.registered()) != 0 {
		t.Error("something of the session stayed after the sign-out")
	}

	enrollTestNetwork(t, instance, testNetworkId)
	owner := (&Sidecar{instance: instance, networkId: &testNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	unsaved := starts.unsaved(owner)
	starts.nextIn(instance, testNetworkId)
	starts.holdsItsCommit(unsaved)
}

// A sign-out that api refuses, as one with no connection is, leaves the device in the network: the next start finds the
// unsaved work as it was, and nothing is marked to go.
func TestHarnessFailedSignOutKeepsUnsavedWork(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOffline, 1))
	world.installAuthority(t, nil)
	networkId := world.sidecar.currentIdentity().NetworkId
	starts := newTestHarnessStartsOn(t, world.instance, networkId)
	unsaved := starts.unsaved(starts.device.workspaceOwners().owner)

	world.api.removeRefusal = &testApiRefusal{status: http.StatusServiceUnavailable, code: "unavailable"}
	if err := world.sidecar.Logout(t.Context()); err == nil {
		t.Fatal("a refused removal signed out")
	}
	if owners := starts.device.workspaceOwners(); len(owners.erased) != 0 || !owners.networks[owners.owner.Network] {
		t.Errorf("after the refusal: %+v", owners)
	}
	starts.nextIn(world.instance, networkId)
	starts.holdsItsCommit(unsaved)
}

// The names in a lock file tell an installation's networks and devices apart and say none of them.
func TestSidecarWorkspaceOwners(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	device := starts.device
	owners := device.workspaceOwners()
	other := (&Sidecar{instance: instance, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners()
	if owners == nil || other == nil || len(owners.networks) != 2 || owners.owner.Instance != other.owner.Instance ||
		owners.owner.Network == other.owner.Network || owners.owner.Device == other.owner.Device || owners.owner.Device == "" {
		t.Fatalf("the owners: %+v and %+v", owners, other)
	}
	if !owners.networks[owners.owner.Network] || !owners.networks[other.owner.Network] || strings.Contains(owners.owner.Network, testNetworkId.String()) {
		t.Errorf("the owners' networks: %+v", owners)
	}
	device.networkId = nil
	if err := instance.forgetNetwork(testNetworkId); err != nil {
		t.Fatal(err)
	}
	if signedOut := device.workspaceOwners(); signedOut.owner.Network != "" || signedOut.networks[owners.owner.Network] || !signedOut.networks[other.owner.Network] ||
		!signedOut.erased[owners.owner.Device] || signedOut.erased[other.owner.Device] {
		t.Errorf("after the sign-out: %+v", signedOut)
	}

	// a file that isn't ours says nothing, and the next sign-out writes it anew
	if err := writeBackendFile(instance.backend, stateWorkspacesPath, []byte("{")); err != nil {
		t.Fatal(err)
	}
	if unread := device.workspaceOwners(); len(unread.erased) != 0 || len(unread.former) != 0 {
		t.Errorf("over a file that doesn't read: %+v", unread)
	}
	if err := instance.forgetNetwork(otherTestNetworkId); err != nil {
		t.Fatal(err)
	}
	if signedOut := device.workspaceOwners(); !signedOut.erased[other.owner.Device] {
		t.Errorf("after the second sign-out: %+v", signedOut)
	}
}

// A folder may go only where every commit in it stands somewhere else too: whichever repository in it has one, wherever
// that is, and whatever names the commit.
func TestHarnessWorkspaceUnsaved(t *testing.T) {
	harness := newHarnessTestWorld(t, nil, nil, nil).harness
	commit := func(dir string, message string) {
		gitStock(t, dir, "-c", "user.name=fixture", "-c", "user.email=fixture@example.com", "commit", "-q", "--allow-empty", "-m", message)
	}
	// a repository at name with one commit
	alone := func(root string, name string) string {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		gitStock(t, dir, "init", "-q", "--initial-branch=main", ".")
		commit(dir, "Only here")
		return dir
	}
	// a clone at name of a remote that has everything in it, the commit of a tag that no branch reaches among it
	clone := func(root string, name string) string {
		remote := alone(t.TempDir(), "remote")
		gitStock(t, remote, "checkout", "-q", "--detach")
		commit(remote, "Released")
		gitStock(t, remote, "tag", "v1")
		gitStock(t, remote, "checkout", "-q", "main")
		dir := filepath.Join(root, name)
		gitStock(t, root, "clone", "-q", remote, dir)
		return dir
	}
	for _, vector := range []struct {
		name    string
		unsaved bool
		make    func(root string)
	}{
		{"an empty folder", false, func(root string) {}},
		{"a repository without a commit", false, func(root string) { gitStock(t, root, "init", "-q", "app") }},
		{"a clone", false, func(root string) { clone(root, "app") }},
		{"a branch of its own history that is pushed", false, func(root string) {
			dir := clone(root, "app")
			gitStock(t, dir, "checkout", "-q", "--orphan", "pages")
			commit(dir, "Pages")
			gitStock(t, dir, "push", "-q", "origin", "pages")
		}},
		{"one that isn't", true, func(root string) {
			dir := clone(root, "app")
			gitStock(t, dir, "checkout", "-q", "--orphan", "pages")
			commit(dir, "Pages")
			gitStock(t, dir, "checkout", "-q", "main")
		}},
		{"a repository without a remote", true, func(root string) { alone(root, "app") }},
		{"its tag alone", true, func(root string) {
			dir := alone(root, "app")
			gitStock(t, dir, "checkout", "-q", "--detach")
			gitStock(t, dir, "tag", "v1")
			gitStock(t, dir, "branch", "-q", "-D", "main")
		}},
		{"one in a hidden folder", true, func(root string) { alone(root, ".cache/app") }},
		{"one in a build folder", true, func(root string) { alone(root, "build/app") }},
		{"one deep down", true, func(root string) { alone(root, "a/b/c/d/e/f/app") }},
		{"one inside a clone", true, func(root string) { alone(clone(root, "app"), "deps/lib") }},
	} {
		root := t.TempDir()
		vector.make(root)
		if unsaved := harness.workspaceUnsaved(t.Context(), root); unsaved != vector.unsaved {
			t.Errorf("%s: unsaved %v", vector.name, unsaved)
		}
	}
}

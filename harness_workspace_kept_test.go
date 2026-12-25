//go:build !ios_extension && !sidecar_http && !js

// Work that isn't saved outlives everything but an act the person confirmed on this device (DESIGN-COMPUTE §7.5; owner
// decision 1177).

package sidecar

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A Harness of a device that is in two networks, over the state of its own installation.
func newTestHarnessDeviceStarts(t *testing.T) (*testHarnessStarts, *SidecarInstance) {
	t.Helper()
	backend, _ := newTestOsBackend(t)
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	starts := newTestHarnessStartsOn(t, instance, testNetworkId)
	starts.within(instance)
	return starts, instance
}

// Leaves the folders in instance's own state, where its Harness and an erase of it look.
func (self *testHarnessStarts) within(instance *SidecarInstance) {
	self.t.Helper()
	self.parent = instance.workspaceDirectory()
	if err := os.MkdirAll(self.parent, 0o700); err != nil {
		self.t.Fatal(err)
	}
}

// The device this installation was in owner's network before, which no record names any more.
func testEarlierDevice(owner harnessWorkspaceOwner) harnessWorkspaceOwner {
	owner.Device = workspaceOwnerName(NewId(), NewId())
	return owner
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

// The keys of one network are lost and the person starts over there. While they may take that back, before the new device's
// login and after it, its folders are as they were; once the start over stands, what isn't saved in them stays.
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

	enrollTestNetwork(t, reopened, testNetworkId)
	if now := (&Sidecar{instance: reopened, networkId: &testNetworkId, log: NewNoopLogger()}).workspaceOwners().owner; now.Network != owner.Network || now.Device == owner.Device {
		t.Fatalf("the new device is %+v, the lost one was %+v", now, owner)
	}
	starts.nextIn(reopened, testNetworkId)
	if starts.holdsItsCommit(unsaved); !starts.stands(saved) {
		t.Error("a folder went that comes back with the old device")
	}

	// somebody let the new device in
	stand := func() error {
		reopened.operationLock.Lock()
		defer reopened.operationLock.Unlock()
		return reopened.editDocumentWithLock(func(document *sidecarStateDocument) error {
			document.dropRetained(testNetworkId)
			return nil
		})
	}
	if err := stand(); err != nil {
		t.Fatal(err)
	}
	starts.nextIn(reopened, testNetworkId)
	if starts.holdsItsCommit(unsaved); starts.stands(saved) {
		t.Error("a folder with nothing unsaved stayed after the start over")
	}
}

// The unlock key of every network is lost, and the person starts over in one of them. The installation is the same one as
// before, so what its agents hadn't saved is still told to be theirs, and stays, for the network that waits too.
func TestHarnessLostUnlockKeyKeepsUnsavedWork(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	starts := newTestHarnessStartsOn(t, instance, testNetworkId)
	owner := starts.device.workspaceOwners().owner
	unsaved, saved := starts.unsaved(owner), starts.leftover(owner)
	other := (&Sidecar{instance: instance, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	theirs := starts.unsaved(other)
	instance.Close()
	keyStore.lose()
	reopened := newInstanceOn(t, backend, keyStore)
	requireError(t, reopened.Unlock(nil), ErrSidecarKeystoreLost)
	if err := reopened.ConfirmNewNetworkDevice(testNetworkId, testEnrolledSignIn); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, reopened, testNetworkId)
	owners := (&Sidecar{instance: reopened, networkId: &testNetworkId, log: NewNoopLogger()}).workspaceOwners()
	if owners.owner.Instance != owner.Instance || owners.owner.Device == owner.Device || !owners.kept[owner.Device] {
		t.Fatalf("the installation is %+v, and was %+v", owners, owner)
	}
	starts.nextIn(reopened, testNetworkId)
	starts.holdsItsCommit(theirs)
	if starts.holdsItsCommit(unsaved); !starts.stands(saved) {
		t.Error("a folder went that comes back with the old device")
	}
}

// A network that was started over goes from this device, by a sign-out or because its account was deleted: the folders of the
// old device whose files were kept go with it, saved or not, as the new device's do. Another network's stay.
func TestHarnessGoneNetworkTakesTheOldDevicesFolders(t *testing.T) {
	for name, forget := range map[string]func(instance *SidecarInstance) error{
		"signed out": func(instance *SidecarInstance) error { return instance.forgetNetwork(testNetworkId) },
		"erased": func(instance *SidecarInstance) error {
			if err := instance.markNetworkErase(testNetworkId, true); err != nil {
				return err
			}
			return instance.FinishNetworkErase(testNetworkId)
		},
	} {
		t.Log(name)
		func() {
			instance, backend, keyStore := enrolledInstance(t)
			enrollTestNetwork(t, instance, otherTestNetworkId)
			starts := newTestHarnessStartsOn(t, instance, testNetworkId)
			former := starts.unsaved(starts.device.workspaceOwners().owner)
			theirs := starts.unsaved((&Sidecar{instance: instance, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners().owner)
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
			enrollTestNetwork(t, reopened, testNetworkId)
			current := starts.unsaved((&Sidecar{instance: reopened, networkId: &testNetworkId, log: NewNoopLogger()}).workspaceOwners().owner)
			// the page and ur erase say both before the person confirms
			if work, err := (&harnessUnsavedReading{parent: starts.parent}).read(t.Context(), reopened, testNetworkId); err != nil || *work != (SidecarUnsavedWork{SessionCount: 2}) {
				t.Errorf("unsaved before it goes: %+v, %v", work, err)
			}
			if err := forget(reopened); err != nil {
				t.Fatal(err)
			}
			starts.nextIn(reopened, otherTestNetworkId)
			if starts.stands(former) || starts.stands(current) {
				t.Errorf("the old device's folder stands: %t, the new one's: %t", starts.stands(former), starts.stands(current))
			}
			starts.holdsItsCommit(theirs)
		}()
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

// A context that ends once over says so.
type testCutContext struct {
	context.Context
	over func() bool
}

func (self *testCutContext) Err() error {
	if self.over() {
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
	starts.world.harness.sweepWorkspacesOf(&testCutContext{Context: t.Context(), over: func() bool { return count() < 3 }}, true)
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
// pushed, and so does the one that an earlier device of this installation left there. A later enrollment in the same
// network has nothing of them, and loses none of its own.
func TestHarnessSignOutTakesAnOpenSession(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	device.commitNote("Goes.\n", "Add the note")
	folder := starts.registered()[device.agent.Run().Id()]
	earlier := starts.unsaved(testEarlierDevice(starts.device.workspaceOwners().owner))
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
	if starts.stands(earlier) || starts.stands(earlier+harnessWorkspaceLockSuffix) {
		t.Error("the folder of an earlier device in the network stayed after the sign-out")
	}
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
	if unread := device.workspaceOwners(); len(unread.erased) != 0 {
		t.Errorf("over a file that doesn't read: %+v", unread)
	}
	if err := instance.forgetNetwork(otherTestNetworkId); err != nil {
		t.Fatal(err)
	}
	if signedOut := device.workspaceOwners(); !signedOut.erased[other.owner.Device] {
		t.Errorf("after the second sign-out: %+v", signedOut)
	}
}

// Git as a person's shell runs it, its commits made at date, "" for now.
func testGitShell(t *testing.T, date string, dir string, args ...string) {
	t.Helper()
	command := exec.Command("git", append([]string{"-c", "user.name=fixture", "-c", "user.email=fixture@example.com", "-c", "protocol.file.allow=always"}, args...)...)
	command.Dir = dir
	command.Env = []string{"HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	if date != "" {
		command.Env = append(command.Env, "GIT_COMMITTER_DATE="+date)
	}
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

// A folder may go only where every commit in it stands somewhere else too: whichever repository in it has one, wherever
// that is, and whatever names the commit.
func TestHarnessWorkspaceUnsaved(t *testing.T) {
	const before = "2020-01-01T00:00:00Z"
	harness := newHarnessTestWorld(t, nil, nil, nil).harness
	commit := func(dir string, message string) {
		testGitShell(t, "", dir, "commit", "-q", "--allow-empty", "-m", message)
	}
	// a repository at name with one commit
	alone := func(root string, name string) string {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		testGitShell(t, "", dir, "init", "-q", "--initial-branch=main", ".")
		commit(dir, "Only here")
		return dir
	}
	// a remote made before any folder, with a tag that no branch reaches
	remote := func() string {
		dir := t.TempDir()
		testGitShell(t, "", dir, "init", "-q", "--initial-branch=main", ".")
		testGitShell(t, before, dir, "commit", "-q", "--allow-empty", "-m", "First")
		testGitShell(t, "", dir, "checkout", "-q", "--detach")
		testGitShell(t, before, dir, "commit", "-q", "--allow-empty", "-m", "Released")
		testGitShell(t, "", dir, "tag", "v1")
		testGitShell(t, "", dir, "checkout", "-q", "main")
		return dir
	}
	clone := func(root string, name string) string {
		dir := filepath.Join(root, name)
		testGitShell(t, "", root, "clone", "-q", remote(), dir)
		return dir
	}
	// a clone whose lib is a submodule, and lib
	submodule := func(root string) (string, string) {
		above := remote()
		testGitShell(t, "", above, "submodule", "--quiet", "add", remote(), "lib")
		testGitShell(t, before, above, "commit", "-q", "-m", "Add lib")
		dir := filepath.Join(root, "app")
		testGitShell(t, "", root, "clone", "-q", "--recurse-submodules", above, dir)
		return dir, filepath.Join(dir, "lib")
	}
	for _, vector := range []struct {
		name    string
		unsaved bool
		make    func(root string)
	}{
		{name: "an empty folder", unsaved: false, make: func(root string) {}},
		{name: "a repository without a commit", unsaved: false, make: func(root string) { testGitShell(t, "", root, "init", "-q", "app") }},
		{name: "a clone", unsaved: false, make: func(root string) { clone(root, "app") }},
		{name: "a branch of its own history that is pushed", unsaved: false, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--orphan", "pages")
			commit(dir, "Pages")
			testGitShell(t, "", dir, "push", "-q", "origin", "pages")
		}},
		{name: "one that isn't", unsaved: true, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--orphan", "pages")
			commit(dir, "Pages")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "a clone's commit that a tag alone names", unsaved: true, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			commit(dir, "Tagged")
			testGitShell(t, "", dir, "tag", "mine")
		}},
		{name: "the same with an older date on it", unsaved: true, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			testGitShell(t, before, dir, "commit", "-q", "--allow-empty", "-m", "Tagged")
			testGitShell(t, "", dir, "tag", "mine")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "the same in a worktree of the clone", unsaved: true, make: func(root string) {
			dir, linked := clone(root, "app"), filepath.Join(root, "linked")
			testGitShell(t, "", dir, "worktree", "add", "-q", "--detach", linked)
			testGitShell(t, before, linked, "commit", "-q", "--allow-empty", "-m", "Tagged")
			testGitShell(t, "", linked, "tag", "mine")
			testGitShell(t, "", dir, "worktree", "remove", "--force", linked)
		}},
		{name: "the same once stock git packed the clone's refs", unsaved: true, make: func(root string) {
			dir, linked := clone(root, "app"), filepath.Join(root, "linked")
			testGitShell(t, "", dir, "worktree", "add", "-q", "--detach", linked)
			testGitShell(t, before, linked, "commit", "-q", "--allow-empty", "-m", "Tagged")
			testGitShell(t, "", linked, "tag", "mine")
			testGitShell(t, "", dir, "worktree", "remove", "--force", linked)
			testGitShell(t, "", dir, "pack-refs", "--all")
		}},
		{name: "what the remote has that only a prefetch brought", unsaved: false, make: func(root string) {
			from, dir := remote(), filepath.Join(root, "app")
			testGitShell(t, "", root, "clone", "-q", from, dir)
			commit(from, "Newer")
			testGitShell(t, "", dir, "fetch", "-q", "--refmap=", "origin", "+refs/heads/*:refs/prefetch/remotes/origin/*")
		}},
		{name: "a note", unsaved: true, make: func(root string) { testGitShell(t, "", clone(root, "app"), "notes", "add", "-m", "Only here") }},
		{name: "a commit that a ref of another name holds", unsaved: true, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			testGitShell(t, before, dir, "commit", "-q", "--allow-empty", "-m", "Set aside")
			testGitShell(t, "", dir, "update-ref", "refs/aside/one", "HEAD")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "one whose ref only begins like the stash", unsaved: true, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			testGitShell(t, before, dir, "commit", "-q", "--allow-empty", "-m", "Set aside")
			testGitShell(t, "", dir, "update-ref", "refs/stash-old", "HEAD")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "one whose ref only begins like those of a store", unsaved: true, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			testGitShell(t, before, dir, "commit", "-q", "--allow-empty", "-m", "Set aside")
			testGitShell(t, "", dir, "update-ref", "refs/ur/aside", "HEAD")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "one that jj keeps of a change it dropped", unsaved: false, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			commit(dir, "Dropped")
			testGitShell(t, "", dir, "update-ref", "refs/jj/keep/one", "HEAD")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "one that a store keeps for another worktree", unsaved: false, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			commit(dir, "Another's")
			testGitShell(t, "", dir, "update-ref", "refs/ur/worktrees/other/one", "HEAD")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "the same after the clone stands on a branch again", unsaved: true, make: func(root string) {
			dir := clone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			commit(dir, "Tagged")
			testGitShell(t, "", dir, "tag", "-a", "-m", "Mine", "mine")
			testGitShell(t, "", dir, "checkout", "-q", "main")
		}},
		{name: "a repository without a remote", unsaved: true, make: func(root string) { alone(root, "app") }},
		{name: "its tag alone", unsaved: true, make: func(root string) {
			dir := alone(root, "app")
			testGitShell(t, "", dir, "checkout", "-q", "--detach")
			testGitShell(t, "", dir, "tag", "v1")
			testGitShell(t, "", dir, "branch", "-q", "-D", "main")
		}},
		{name: "one in a hidden folder", unsaved: true, make: func(root string) { alone(root, ".cache/app") }},
		{name: "one in a build folder", unsaved: true, make: func(root string) { alone(root, "build/app") }},
		{name: "one deep down", unsaved: true, make: func(root string) { alone(root, "a/b/c/d/e/f/app") }},
		{name: "one inside a clone", unsaved: true, make: func(root string) { alone(clone(root, "app"), "deps/lib") }},
		{name: "a bare repository", unsaved: true, make: func(root string) {
			testGitShell(t, "", root, "clone", "-q", "--bare", alone(t.TempDir(), "app"), "app.git")
		}},
		{name: "a bare repository without a commit", unsaved: false, make: func(root string) { testGitShell(t, "", root, "init", "-q", "--bare", "app.git") }},
		{name: "a clone with a submodule", unsaved: false, make: func(root string) { submodule(root) }},
		{name: "a submodule with a commit of its own", unsaved: true, make: func(root string) {
			_, lib := submodule(root)
			commit(lib, "In lib")
		}},
		{name: "a submodule with one on another branch", unsaved: true, make: func(root string) {
			_, lib := submodule(root)
			testGitShell(t, "", lib, "checkout", "-q", "-b", "mine")
			commit(lib, "In lib")
			testGitShell(t, "", lib, "checkout", "-q", "--detach", "origin/main")
		}},
		{name: "the same once the submodule's folder went", unsaved: true, make: func(root string) {
			dir, lib := submodule(root)
			testGitShell(t, "", lib, "checkout", "-q", "-b", "mine")
			commit(lib, "In lib")
			testGitShell(t, "", lib, "checkout", "-q", "--detach", "origin/main")
			testGitShell(t, "", dir, "submodule", "--quiet", "deinit", "-f", "lib")
		}},
	} {
		root := t.TempDir()
		info, err := os.Stat(root)
		if err != nil {
			t.Fatal(err)
		}
		vector.make(root)
		if unsaved := harness.workspaceUnsaved(t.Context(), root, info.ModTime().Unix()); unsaved != vector.unsaved {
			t.Errorf("%s: unsaved %v", vector.name, unsaved)
		}
	}
}

// A folder's lock file says when the folder was made, and a start that takes the folder back leaves that as it was.
func TestHarnessFolderKeepsWhenItWasMade(t *testing.T) {
	starts := newTestHarnessStarts(t)
	name := starts.leftover(starts.owners.owner)
	info, err := os.Stat(filepath.Join(starts.parent, name))
	if err != nil {
		t.Fatal(err)
	}
	take := func(change func(lock *harnessFolderLock)) {
		t.Helper()
		_, lock, root, err := takeHarnessFolder(starts.parent, name, starts.owners.owner)
		if err != nil {
			t.Fatal(err)
		}
		change(lock)
		if err := errors.Join(lock.write(), root.Close(), lock.release()); err != nil {
			t.Fatal(err)
		}
	}
	take(func(lock *harnessFolderLock) {
		if made := info.ModTime().Unix() - lock.madeSeconds(); made < 0 || 1 < made {
			t.Errorf("the lock file is %d seconds older than the folder", made)
		}
		lock.mark.MadeMs = 1_600_000_000_000
	})
	// a process that ended while it wrote a shorter mark over a longer one leaves the end of that
	lockPath := filepath.Join(starts.parent, name+harnessWorkspaceLockSuffix)
	mark, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, append(mark, `"kept_ms":1}`...), 0o600); err != nil {
		t.Fatal(err)
	}
	take(func(lock *harnessFolderLock) {
		if lock.madeSeconds() != 1_600_000_000 {
			t.Errorf("made at %d after it was taken back", lock.madeSeconds())
		}
	})
}

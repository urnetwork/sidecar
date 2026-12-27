//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The count is of what an erase would take, no more: the network's own folders on this device, an open session's and an
// earlier device's among them, each by whether what is in it stands anywhere else. What doesn't read is said apart, and never told as saved.
// Counting changes nothing: the erase then takes the same folders, and nothing is left to count.
func TestUnsavedWorkOfANetwork(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	device.commitNote("Goes.\n", "Add the note")
	open := starts.registered()[device.agent.Run().Id()]
	own := starts.device.workspaceOwners().owner
	other := (&Sidecar{instance: instance, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners().owner

	count := func(ctx context.Context, networkId Id) SidecarUnsavedWork {
		t.Helper()
		reading := &harnessUnsavedReading{parent: starts.parent, held: device.world.harness.heldFolders()}
		work, err := reading.read(ctx, instance, networkId)
		if err != nil {
			t.Fatal(err)
		}
		return *work
	}
	if work := count(t.Context(), testNetworkId); work != (SidecarUnsavedWork{SessionCount: 1}) {
		t.Fatalf("one open session with a commit that isn't pushed: %+v", work)
	}

	unsaved, saved, theirs := starts.unsaved(own), starts.leftover(own), starts.unsaved(other)
	broken := starts.leftover(own)
	if err := os.WriteFile(filepath.Join(starts.parent, broken, ".git"), []byte("gitdir: "+filepath.Join(t.TempDir(), "gone")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	earlier := starts.unsaved(testEarlierDevice(own))
	// not this device's to erase: another installation's in the same network, and one whose lock file doesn't read
	installation := own
	installation.Instance = workspaceOwnerName(NewId(), Id{})
	elsewhere, unknown := starts.unsaved(installation), starts.unsaved(own)
	if err := os.WriteFile(filepath.Join(starts.parent, unknown+harnessWorkspaceLockSuffix), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if work := count(t.Context(), testNetworkId); work != (SidecarUnsavedWork{SessionCount: 3, UnreadCount: 1}) {
		t.Fatalf("an open session, an unsaved folder, an earlier device's, a saved one and one that doesn't read: %+v", work)
	}
	if work := count(t.Context(), otherTestNetworkId); work != (SidecarUnsavedWork{SessionCount: 1}) {
		t.Fatalf("the other network: %+v", work)
	}
	if work := count(t.Context(), NewId()); work != (SidecarUnsavedWork{}) {
		t.Fatalf("a network this device isn't in: %+v", work)
	}

	// a count that is cut short knows less, and says so
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if work := count(ended, testNetworkId); work != (SidecarUnsavedWork{UnreadCount: 5}) {
		t.Fatalf("a count that ended at once: %+v", work)
	}
	for _, name := range []string{open, saved, broken} {
		if !starts.stands(name) {
			t.Errorf("counting removed %s", name)
		}
	}

	if err := instance.markNetworkErase(testNetworkId, true); err != nil {
		t.Fatal(err)
	}
	if work := count(t.Context(), testNetworkId); work != (SidecarUnsavedWork{SessionCount: 3, UnreadCount: 1}) {
		t.Fatalf("an erase that has begun and took no folder yet: %+v", work)
	}
	if err := instance.eraseWorkspaces(testNetworkId); err != nil {
		t.Fatal(err)
	}
	device.world.harness.endErasedRuns()
	if work := count(t.Context(), testNetworkId); work != (SidecarUnsavedWork{}) {
		t.Errorf("after the folders went: %+v", work)
	}
	for _, name := range []string{open, unsaved, earlier, saved, broken} {
		if starts.stands(name) {
			t.Errorf("%s was counted for the erase, which left it", name)
		}
	}
	starts.holdsItsCommit(theirs)
	starts.holdsItsCommit(elsewhere)
	starts.holdsItsCommit(unknown)
}

// A place that can't be listed is an error, never nothing unsaved; one that isn't there holds nothing.
func TestUnsavedWorkWhereTheFoldersDontList(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	file := filepath.Join(starts.parent, "a file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if work, err := (&harnessUnsavedReading{parent: file}).read(t.Context(), instance, testNetworkId); err == nil {
		t.Errorf("a file in the folders' place: %+v", work)
	}
	if work, err := (&harnessUnsavedReading{parent: filepath.Join(starts.parent, "none")}).read(t.Context(), instance, testNetworkId); err != nil || *work != (SidecarUnsavedWork{}) {
		t.Errorf("no such place: %+v, %v", work, err)
	}
}

// The same count from a running Sidecar, and from its state alone once nobody has it open, as a phone asks after the
// deletion signed its person out: the key store there is another by now, and isn't asked.
func TestUnsavedWorkWithAndWithoutASidecar(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	starts := newTestHarnessStarts(t)
	component, err := sidecarComputeComponent[sidecarHarness](world.sidecar, harnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	starts.parent = component.harness.workspaceArgs().parent()
	own := world.sidecar.workspaceOwners().owner
	starts.unsaved(own)
	starts.unsaved(own)
	starts.leftover(own)
	if work, err := world.sidecar.UnsavedWork(t.Context()); err != nil || *work != (SidecarUnsavedWork{SessionCount: 2}) {
		t.Fatalf("a running Sidecar's: %+v, %v", work, err)
	}

	world.reopen(t, nil).Close()
	closed := func(networkId Id) (*SidecarUnsavedWork, error) {
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		return SidecarStateUnsavedWork(t.Context(), &SidecarInstanceArgs{Backend: backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()}, "", networkId)
	}
	if work, err := closed(world.networkId); err != nil || *work != (SidecarUnsavedWork{SessionCount: 2}) {
		t.Errorf("its state alone: %+v, %v", work, err)
	}
	if work, err := closed(NewId()); err != nil || *work != (SidecarUnsavedWork{}) {
		t.Errorf("another network of it: %+v, %v", work, err)
	}
	if err := os.WriteFile(filepath.Join(world.directory, "sidecar.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if work, err := closed(world.networkId); !errors.Is(err, ErrSidecarStoreFailed) {
		t.Errorf("a state that doesn't read: %+v, %v", work, err)
	}
}

// The network's backend, whose write queue can't be listed.
type testUnlistedQueueBackend struct {
	SidecarStoreBackend
	SidecarStoreLogBackend
}

func (self *testUnlistedQueueBackend) List(prefix string) ([]SidecarStoreEntry, error) {
	if strings.Contains(prefix, "/"+evsComponentName+"/"+evsQueueDirectory+"/") {
		return nil, fmt.Errorf("%w: the test's disk", ErrSidecarStoreFailed)
	}
	return self.SidecarStoreBackend.List(prefix)
}

// With no store of the network open, as while the device is locked, what a sign-out would lose is counted by the queue's
// files, from a running Sidecar and from its state alone: those that wait, and "there may be more" where one ended, or
// where they can't be listed. Never "nothing".
func TestUnsavedChangesAreCountedWithoutTheStore(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	if world.sidecar.EvsClient() != nil {
		t.Fatal("the world has a store")
	}
	if _, err := sidecarComputeComponent[sidecarHarness](world.sidecar, harnessComponentName); err != nil {
		t.Fatal(err)
	}
	queue := filepath.Join(world.directory, filepath.FromSlash(networkDirectoryPath(world.networkId)), evsComponentName, evsQueueDirectory)
	write := func(name string) {
		t.Helper()
		file := filepath.Join(queue, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("sealed"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	requires := func(what string, want SidecarUnsavedWork) {
		t.Helper()
		if work, err := world.sidecar.UnsavedWork(t.Context()); err != nil || *work != want {
			t.Errorf("%s, a running Sidecar's: %+v, %v", what, work, err)
		}
		backend, err := NewSidecarOsBackend(world.directory)
		if err != nil {
			t.Fatal(err)
		}
		args := &SidecarInstanceArgs{Backend: backend, KeyStore: newFakeKeyStore(), Settings: cheapKeychainSettings()}
		if work, err := SidecarStateUnsavedWork(t.Context(), args, "", world.networkId); err != nil || *work != want {
			t.Errorf("%s, its state alone: %+v, %v", what, work, err)
		}
	}
	requires("nothing was queued", SidecarUnsavedWork{})
	write(evsQueueWaitingName(1))
	write(evsQueueWaitingName(2))
	requires("two wait", SidecarUnsavedWork{ChangeCount: 2})
	write(evsQueueEndedName(NewId()))
	requires("two wait and one ended", SidecarUnsavedWork{ChangeCount: 2, ChangesUnread: true})

	backend := world.sidecar.instance.backend
	logs, ok := backend.(SidecarStoreLogBackend)
	if !ok {
		t.Fatalf("the world's backend is a %T", backend)
	}
	world.sidecar.instance.backend = &testUnlistedQueueBackend{SidecarStoreBackend: backend, SidecarStoreLogBackend: logs}
	defer func() { world.sidecar.instance.backend = backend }()
	if work, err := world.sidecar.UnsavedWork(t.Context()); err != nil || *work != (SidecarUnsavedWork{ChangesUnread: true}) {
		t.Errorf("a queue that can't be listed: %+v, %v", work, err)
	}
}

// The app is killed twice while its session has files that no commit has: one changed in a repository, and one outside
// of any. The session comes back to both as the agent left them, in the same folder.
func TestHarnessUnsavedFilesOutliveTheApp(t *testing.T) {
	starts := newTestHarnessStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	events := device.prompt("Change the read me, and note the plan.",
		testHarnessGitCall(t, "clone", "clone", device.remote(), "work"),
		[3]string{"readme", "read", `{"path":"work/README.md"}`},
		[3]string{"change", "write", `{"path":"work/README.md","content":"Changed, in no commit.\n"}`},
		[3]string{"plan", "write", `{"path":"notes/plan.txt","content":"In no repository.\n"}`})
	device.answered(events, "clone", "Cloning into 'work'...")
	folder := starts.registered()[device.agent.Run().Id()]
	if !harnessWorkspaceFolderName(folder) || !starts.stands(folder) {
		t.Fatalf("the open run names %q", folder)
	}

	harness := device.world.harness
	for start := 1; start <= 2; start++ {
		starts.kill(harness)
		next, reopened, err := starts.next()
		if err != nil || len(reopened) != 1 || reopened[0].Id() != device.agent.Id() {
			t.Fatalf("start %d reopened %d: %v", start, len(reopened), err)
		}
		harness, device.agent, device.log = next, reopened[0], harnessCollect(t, reopened[0])
		if name := starts.registered()[device.agent.Run().Id()]; name != folder {
			t.Errorf("start %d: the run names %q after it came back to %q", start, name, folder)
		}
	}
	events = device.prompt("What did you leave?",
		[3]string{"readme again", "read", `{"path":"work/README.md"}`},
		[3]string{"plan again", "read", `{"path":"notes/plan.txt"}`},
		testHarnessGitCall(t, "status", "-C", "work", "status", "--short"))
	device.answered(events, "readme again", "Changed, in no commit.")
	device.answered(events, "plan again", "In no repository.")
	device.answered(events, "status", "M README.md")
}

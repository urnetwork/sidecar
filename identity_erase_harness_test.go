//go:build !ios_extension && !sidecar_http && !js

// What an erase after a deleted account does with the folders sessions worked in (owner decisions 1170, 1177, 1181).

package sidecar

import (
	"errors"
	"os"
	"runtime"
	"testing"
)

// Leaves the folders where harness keeps its own: in the device's state where that is on a disk.
func (self *testHarnessStarts) under(harness *Harness) {
	harness.workspaceParent = self.parent
	self.parent = harness.workspaceArgs().parent()
}

// The account is gone at the server, and the person confirms the erase on this device. The folder of its network goes
// with the commit nobody pushed; the one of a second network on the same device keeps its own.
func TestErasingANetworkTakesItsSessionsFoldersAndNoOthers(t *testing.T) {
	world := newTestNetworkEraseWorld(t)
	starts := newTestHarnessStarts(t)
	component, err := sidecarComputeComponent[sidecarHarness](world.sidecar, harnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	starts.under(component.harness)
	otherNetworkId := NewId()
	enrollTestNetwork(t, world.instance, otherNetworkId)
	other := (&Sidecar{instance: world.instance, networkId: &otherNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	own := world.sidecar.workspaceOwners().owner
	if own.Device == "" || own.Device == other.Device {
		t.Fatalf("the device is %q in one network and %q in the other", own.Device, other.Device)
	}
	mine, kept, theirs := starts.unsaved(own), starts.unsaved(own), starts.unsaved(other)
	// one that an earlier start had left standing for its unsaved work
	parent, err := os.OpenRoot(starts.parent)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	lock, err := lockHarnessFolder(parent, kept)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(lock.read(), lock.keep(nil, 1), lock.release()); err != nil {
		t.Fatal(err)
	}

	manager := world.sidecar.runningGeneration().tokenManager.Load()
	manager.end(SidecarReasonNetworkDeleted)
	awaitSidecarStatus(t, world.sidecar, func(status SidecarStatus) bool { return status.Reason == SidecarReasonNetworkDeleted })
	starts.holdsItsCommit(mine)

	if err := world.sidecar.EraseDeletedNetwork(t.Context(), world.networkId, SidecarActConfirmed, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{mine, kept} {
		if starts.stands(name) || starts.stands(name+harnessWorkspaceLockSuffix) {
			t.Errorf("the folder %s of the erased network stayed", name)
		}
	}
	starts.holdsItsCommit(theirs)
	world.assertOwn(t, false)
}

// A session that is open as the network is erased ends, and its folder goes with the commit it hadn't pushed. The
// Harness goes on.
func TestErasingANetworkEndsAnOpenSession(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	device.commitNote("Goes.\n", "Add the note")
	folder := starts.registered()[device.agent.Run().Id()]
	other := (&Sidecar{instance: instance, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	theirs := starts.unsaved(other)

	if err := instance.markNetworkErase(testNetworkId, true); err != nil {
		t.Fatal(err)
	}
	if err := instance.eraseWorkspaces(testNetworkId); err != nil {
		t.Fatal(err)
	}
	starts.device.networkId = nil
	starts.world.harness.endErasedRuns()
	if err := instance.FinishNetworkErase(testNetworkId); err != nil {
		t.Fatal(err)
	}
	if starts.stands(folder) || starts.stands(folder+harnessWorkspaceLockSuffix) || len(starts.registered()) != 0 {
		t.Error("something of the session stayed after the erase")
	}
	if len(starts.world.harness.Agents()) != 0 {
		t.Error("a session of the erased network is still open")
	}
	starts.holdsItsCommit(theirs)
}

// All that is left of a network is the folder of a device that an earlier build signed out of it. That is kept of the
// network too, so nobody's word but the server's erases it, and the question leaves it alone.
func TestAnEarlierDevicesFolderNeedsTheServersWordToo(t *testing.T) {
	starts, instance := newTestHarnessDeviceStarts(t)
	waiting := newTestRunningSidecar(t, instance, nil, testSidecarSettings(newTestSidecarPlatform()))
	networkId := NewId()
	if err := waiting.HearNetworkDeleted(t.Context(), networkId, ""); err != nil {
		t.Fatalf("a network of which nothing is kept: %v", err)
	}
	owner := (&Sidecar{instance: instance, networkId: &testNetworkId, log: NewNoopLogger()}).workspaceOwners().owner
	owner.Network = workspaceOwnerName(instance.currentDocument().InstanceId, networkId)
	folder := starts.unsaved(testEarlierDevice(owner))
	requireError(t, waiting.HearNetworkDeleted(t.Context(), networkId, ""), ErrSidecarDeletionNoSignIn)
	starts.holdsItsCommit(folder)
}

// Killed right after the mark: the next start names the folders from the mark alone, the network's record being gone,
// and the first Harness of any network takes them.
func TestAnEraseCutShortTakesTheFoldersAtTheNextStart(t *testing.T) {
	instance, backend, keyStore := enrolledInstance(t)
	enrollTestNetwork(t, instance, otherTestNetworkId)
	starts := newTestHarnessStartsOn(t, instance, testNetworkId)
	mine := starts.unsaved(starts.device.workspaceOwners().owner)
	if err := instance.markNetworkErase(testNetworkId, true); err != nil {
		t.Fatal(err)
	}
	instance.Close()

	reopened := newInstanceOn(t, backend, keyStore)
	if err := reopened.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	if reopened.networkErasePending(testNetworkId) {
		t.Fatal("the start left the erase undone")
	}
	theirs := starts.unsaved((&Sidecar{instance: reopened, networkId: &otherTestNetworkId, log: NewNoopLogger()}).workspaceOwners().owner)
	starts.nextIn(reopened, otherTestNetworkId)
	if starts.stands(mine) {
		t.Error("a folder of the erased network stayed")
	}
	starts.holdsItsCommit(theirs)
}

// A folder that can't be removed holds up nothing else of a sign-out and is never called gone: the answer is pending, and
// the next look takes it.
func TestASignOutSaysThatAFolderIsLeft(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	world.installAuthority(t, nil)
	starts := newTestHarnessStarts(t)
	component, err := sidecarComputeComponent[sidecarHarness](world.sidecar, harnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	component.harness.workspaceParent = starts.parent
	networkId := world.sidecar.Identity().NetworkId
	mine := starts.unsaved(world.sidecar.workspaceOwners().owner)
	// the directory of the folders doesn't list just now: a file is in its place, of which Windows says that nothing is there
	aside := starts.parent + ".aside"
	allow := func() {}
	if runtime.GOOS == "windows" {
		allow = denyTestDirectory(t, starts.parent)
	} else if err := errors.Join(os.Rename(starts.parent, aside), os.WriteFile(starts.parent, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := world.sidecar.Logout(t.Context()); !errors.Is(err, ErrSidecarErasePending) || !errors.Is(err, errSessionFolderLeft) {
		t.Fatalf("a sign-out that left a folder answers %v", err)
	}
	if networks := world.instance.Networks(); len(networks) != 0 || world.instance.networkErasePending(networkId) {
		t.Errorf("the device is still in %v", networks)
	}
	allow()
	if runtime.GOOS == "windows" {
		// it lists again
	} else if err := errors.Join(os.Remove(starts.parent), os.Rename(aside, starts.parent)); err != nil {
		t.Fatal(err)
	}
	if !starts.stands(mine) {
		t.Fatal("the folder went")
	}
	if !component.harness.sweepWorkspacesOf(t.Context(), true) || starts.stands(mine) {
		t.Error("the next look left the folder")
	}
}

// A plain sign-out on a device whose Harness runs on, as a phone's app does: the folder of a session closed long ago,
// kept until now for the work it hadn't saved, goes with the network, and the Sidecar can enroll again.
func TestASignOutTakesTheFoldersWhileTheHarnessRunsOn(t *testing.T) {
	world := newTestEnrollWorld(t)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.platform.connected.Set(true)
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	// a verified log that never admitted it: nothing to sign out of
	world.installAuthority(t, nil)
	starts := newTestHarnessStarts(t)
	component, err := sidecarComputeComponent[sidecarHarness](world.sidecar, harnessComponentName)
	if err != nil {
		t.Fatal(err)
	}
	starts.under(component.harness)
	otherNetworkId := NewId()
	enrollTestNetwork(t, world.instance, otherNetworkId)
	kept := starts.unsaved(world.sidecar.workspaceOwners().owner)
	theirs := starts.unsaved((&Sidecar{instance: world.instance, networkId: &otherNetworkId, log: NewNoopLogger()}).workspaceOwners().owner)

	if err := world.sidecar.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if starts.stands(kept) || starts.stands(kept+harnessWorkspaceLockSuffix) {
		t.Error("a folder of the network signed out of stayed")
	}
	starts.holdsItsCommit(theirs)
	if err := world.enroll(t.Context()); err != nil {
		t.Fatal(err)
	}
	awaitSidecarStatus(t, world.sidecar, atStatus(SidecarStateOnline, 1))
	after, err := sidecarComputeComponent[sidecarHarness](world.sidecar, harnessComponentName)
	if err != nil || after.harness != component.harness {
		t.Errorf("the Harness did not run on: %v", err)
	}
	mine := starts.unsaved(world.sidecar.workspaceOwners().owner)
	component.harness.sweepWorkspacesOf(t.Context(), true)
	starts.holdsItsCommit(mine)
}

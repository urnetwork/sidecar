//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An enclave's later boots on Google Cloud against sidecartest's FakeGcp (DESIGN-COMPUTE.md §11.7's fresh boot, §11.10's
// image update; ENC-6, SCOPE-4): its VM started again on the next incarnation's boot values, and the stack moved to a
// second VM, its data disk after it.

package sidecar_test

import (
	"encoding/base64"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The device's stack of an agents' enclave on cpu-2, booted with first.
func (self *testCloudGcpAdapterDevice) createEnclave(t *testing.T, first *sidecar.CloudVmBoot) (*sidecar.CloudGcpStackForTest, *sidecar.CloudStackResources) {
	t.Helper()
	self.signIn(t, sidecar.Id{})
	stackId := sidecar.NewId()
	resources, err := self.adapter.CreateStack(t.Context(), &sidecar.CloudCreateArgs{
		StackId: stackId, Plan: self.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2"), Invite: first.Invite,
		Bootstrap: first.Bootstrap, Nonce: first.Nonce, Identity: self.identity(t, stackId),
	})
	if err != nil {
		t.Fatal(err)
	}
	return sidecar.NewCloudGcpStackForTest(stackId, testCloudGcpProject, testCloudGcpProjectNumber, testCloudGcpRegion, testCloudGcpZone), resources
}

// The VM's metadata for boot.
func testCloudGcpBootMetadata(boot *sidecar.CloudVmBoot) map[string]string {
	return map[string]string{
		"ur-bootstrap": base64.RawURLEncoding.EncodeToString(boot.Bootstrap), "ur-nonce": base64.RawURLEncoding.EncodeToString(boot.Nonce),
		"ur-invite": boot.Invite,
	}
}

// The boot values of the incarnation label names.
func testCloudGcpBoot(label string) *sidecar.CloudVmBoot {
	return &sidecar.CloudVmBoot{Bootstrap: []byte("a synthetic B, " + label), Nonce: []byte("a synthetic nonce, " + label), Invite: "ur-authkey-synthetic-" + label + "#bundle"}
}

// A restart stops the VM, replaces B, the nonce and the invite together and starts it, under the kept credential alone:
// the guest that boots reads the next incarnation's values and never the first's.
func TestCloudGcpRestartGivesTheVmItsNextBootValues(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	world.fake.OnVmStart(func(instance string, metadata map[string]string) string {
		return "booted with " + metadata["ur-nonce"] + "\n"
	})
	first, second := testCloudGcpBoot("first"), testCloudGcpBoot("second")
	stack, resources := device.createEnclave(t, first)
	made := len(world.fake.Calls())
	if err := device.adapter.RestartVm(ctx, resources, second); err != nil {
		t.Fatal(err)
	}
	if metadata := world.fake.InstanceMetadata(stack.Instance); !maps.Equal(metadata, testCloudGcpBootMetadata(second)) {
		t.Fatalf("the VM's metadata: %q", metadata)
	}
	output, err := device.adapter.ReadConsole(ctx, resources, 1024*1024)
	want := "booted with " + testCloudGcpBootMetadata(first)["ur-nonce"] + "\nbooted with " + testCloudGcpBootMetadata(second)["ur-nonce"] + "\n"
	if err != nil || string(output) != want {
		t.Fatalf("the console: %q, %v", output, err)
	}
	if world.fake.DiskUser(stack.Disk) != stack.Instance {
		t.Fatal("the restart took the data disk off the VM")
	}
	for _, call := range world.fake.Calls()[made:] {
		if call.Principal == "owner" || call.Principal == "none" || call.Status != http.StatusOK {
			t.Errorf("a call of the restart: %+v", call)
		}
	}
	made = len(world.fake.Calls())
	err = device.adapter.RestartVm(ctx, resources, &sidecar.CloudVmBoot{Bootstrap: second.Bootstrap, Invite: second.Invite})
	testCloudGcpRefusedWith(t, "a restart with no nonce", err, sidecar.CloudCodeInvalid)
	if len(world.fake.Calls()) != made {
		t.Fatal("a restart with no nonce asked Google")
	}
}

// An image update's four acts. The kept credential makes nothing, so each act that makes or moves asks for the person's
// sign-in for the stack. The next VM is made beside the first without the data disk, once, with the stack's role on it.
// The disk moves with the first VM stopped, going on where a lost answer left it, and the sign-in is spent. The first VM
// is deleted under the kept credential, twice without harm. What the stack is found by, manages and deletes from then on
// is the next VM, on this device and on one that signs in later.
func TestCloudGcpUpdateMovesTheStackToItsNextVm(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	mover := sidecar.CloudVmMover(device.adapter)
	ctx := t.Context()
	stack, resources := device.createEnclave(t, testCloudGcpBoot("first"))
	machineType := device.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2").MachineType

	next, err := mover.NextVm(resources, 2)
	if err != nil {
		t.Fatal(err)
	}
	nextInstance := stack.Instance + "-2"
	wantNames := maps.Clone(resources.Names)
	wantNames["instance"] = nextInstance
	// the create made the data disk, and the next VM takes it over: no refusal of that one's start may take it away
	if wantNames[sidecar.CloudNameMadeDisk] == "" {
		t.Fatalf("the create names no disk that it made: %q", wantNames)
	}
	delete(wantNames, sidecar.CloudNameMadeDisk)
	if !maps.Equal(next.Names, wantNames) || len(nextInstance) > 63 {
		t.Fatalf("the next VM's names: %q", next.Names)
	}
	_, err = mover.NextVm(resources, 1)
	testCloudGcpRefusedWith(t, "a next VM of the first incarnation", err, sidecar.CloudCodeInvalid)

	boot := testCloudGcpBoot("second")
	args := &sidecar.CloudNextVmArgs{Next: next, Kind: sidecar.CloudKindAgentsEnclave, MachineType: machineType, Boot: boot}
	made := len(world.fake.Calls())
	testCloudGcpRefusedWith(t, "a move with no sign-in", mover.MoveReady(resources), sidecar.CloudCodeSignIn)
	testCloudGcpRefusedWith(t, "a next VM with no sign-in", mover.MakeNextVm(ctx, args), sidecar.CloudCodeSignIn)
	if len(world.fake.Calls()) != made {
		t.Fatal("a move with no sign-in asked Google")
	}

	device.signIn(t, stack.StackId)
	if err := mover.MoveReady(resources); err != nil {
		t.Fatal(err)
	}
	inserts := func(call sidecartest.FakeGcpCall) bool {
		return call.Method == http.MethodPost && strings.HasSuffix(call.Path, "/instances")
	}
	world.fake.LoseAnswers(inserts)
	if err := mover.MakeNextVm(ctx, args); err == nil {
		t.Fatal("a next VM whose answer was lost was made")
	}
	world.fake.LoseAnswers(nil)
	if err := mover.MakeNextVm(ctx, args); err != nil {
		t.Fatal(err)
	}
	if metadata := world.fake.InstanceMetadata(nextInstance); !maps.Equal(metadata, testCloudGcpBootMetadata(boot)) {
		t.Fatalf("the next VM's metadata: %q", metadata)
	}
	if first, second := world.fake.InstancePolicy(stack.Instance), world.fake.InstancePolicy(nextInstance); len(second) != 1 ||
		second[0].Role != first[0].Role || !slices.Equal(second[0].Members, first[0].Members) {
		t.Fatalf("the next VM's policy: %+v", second)
	}
	if status, err := device.adapter.Status(ctx, resources); err != nil || status.State != "running" || world.fake.DiskUser(stack.Disk) != stack.Instance {
		t.Fatalf("the first VM while the next boots: %+v, %v", status, err)
	}
	if err := world.fake.WriteSerial(nextInstance, "ur-cloud-v1 boot test line\n"); err != nil {
		t.Fatal(err)
	}
	if output, err := device.adapter.ReadConsole(ctx, next, 1024*1024); err != nil || string(output) != "ur-cloud-v1 boot test line\n" {
		t.Fatalf("the next VM's console: %q, %v", output, err)
	}

	world.fake.LoseAnswers(func(call sidecartest.FakeGcpCall) bool {
		return strings.Contains(call.Path, "detachDisk")
	})
	if err := mover.MoveDataDisk(ctx, resources, next); err == nil || world.fake.DiskUser(stack.Disk) != "" {
		t.Fatalf("a move cut off with the disk detached: %v, on %q", err, world.fake.DiskUser(stack.Disk))
	}
	world.fake.LoseAnswers(nil)
	if err := mover.MoveDataDisk(ctx, resources, next); err != nil {
		t.Fatal(err)
	}
	if status, err := device.adapter.Status(ctx, resources); err != nil || status.State != "stopped" || world.fake.DiskUser(stack.Disk) != nextInstance {
		t.Fatalf("the first VM after the move: %+v, %v", status, err)
	}
	testCloudGcpRefusedWith(t, "the sign-in after the move", mover.MoveReady(next), sidecar.CloudCodeSignIn)
	if err := mover.MoveDataDisk(ctx, resources, next); err != nil {
		t.Fatalf("a move already made: %v", err)
	}
	for range 2 {
		if err := device.adapter.DeleteVm(ctx, resources); err != nil {
			t.Fatal(err)
		}
	}
	if left := world.fake.Resources(); slices.Contains(left, "instance:"+stack.Instance) || !slices.Contains(left, "instance:"+nextInstance) || !slices.Contains(left, "disk:"+stack.Disk) {
		t.Fatalf("after the first VM's delete: %q", left)
	}
	if status, err := device.adapter.Status(ctx, next); err != nil || status.State != "running" || status.DataDiskGiB == 0 {
		t.Fatalf("the next VM: %+v, %v", status, err)
	}

	// a device that signs in now finds the VM the stack is on, and deletes all of it
	other := world.adapterDevice(t, nil)
	credential := other.signIn(t, stack.StackId)
	if !maps.Equal(credential.Identifiers, next.Names) {
		t.Fatalf("a later device's credential: %+v", credential)
	}
	if err := other.adapter.Delete(ctx, next); err != nil {
		t.Fatal(err)
	}
	if left := world.fake.Resources(); len(left) != 0 {
		t.Fatalf("left after the delete: %q", left)
	}
}

// Google gives a disk to one VM at a time. While a VM of the person's own has the stack's data disk, no next VM is made and
// a move already begun stops nothing; both say so, and both go on once the disk is free again.
func TestCloudGcpUpdateWaitsForADiskAnotherVmHas(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	stack, resources := device.createEnclave(t, testCloudGcpBoot("first"))
	next, err := device.adapter.NextVm(resources, 2)
	if err != nil {
		t.Fatal(err)
	}
	args := &sidecar.CloudNextVmArgs{
		Next: next, Kind: sidecar.CloudKindAgentsEnclave, MachineType: device.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2").MachineType, Boot: testCloudGcpBoot("second"),
	}
	device.signIn(t, stack.StackId)
	if err := world.fake.AttachByHand(ctx, testCloudGcpZone, "a-vm-by-hand", stack.Disk); err == nil || !strings.Contains(err.Error(), "RESOURCE_IN_USE") {
		t.Fatalf("a second VM took the disk: %v", err)
	}
	elsewhere := func() {
		t.Helper()
		if err := world.fake.DetachByHand(ctx, testCloudGcpZone, stack.Disk); err != nil {
			t.Fatal(err)
		}
		if err := world.fake.AttachByHand(ctx, testCloudGcpZone, "a-vm-by-hand", stack.Disk); err != nil {
			t.Fatal(err)
		}
	}
	elsewhere()
	testCloudGcpRefusedWith(t, "a next VM while another has the disk", device.adapter.MakeNextVm(ctx, args), sidecar.CloudCodeConflict)
	if _, state := world.fake.Instance(next.Names["instance"]); state != "" {
		t.Fatalf("the next VM was made: %s", state)
	}

	if err := world.fake.DetachByHand(ctx, testCloudGcpZone, stack.Disk); err != nil {
		t.Fatal(err)
	}
	if err := device.adapter.MakeNextVm(ctx, args); err != nil {
		t.Fatal(err)
	}
	if err := world.fake.AttachByHand(ctx, testCloudGcpZone, "a-vm-by-hand", stack.Disk); err != nil {
		t.Fatal(err)
	}
	testCloudGcpRefusedWith(t, "the move while another has the disk", device.adapter.MoveDataDisk(ctx, resources, next), sidecar.CloudCodeConflict)
	if _, state := world.fake.Instance(stack.Instance); state != "RUNNING" || world.fake.DiskUser(stack.Disk) != "a-vm-by-hand" {
		t.Fatalf("after the refused move the first VM is %s and %s has the disk", state, world.fake.DiskUser(stack.Disk))
	}
	if err := device.adapter.MoveReady(resources); err != nil {
		t.Fatalf("a refused move spent the sign-in: %v", err)
	}
	if err := world.fake.DetachByHand(ctx, testCloudGcpZone, stack.Disk); err != nil {
		t.Fatal(err)
	}
	if err := device.adapter.MoveDataDisk(ctx, resources, next); err != nil || world.fake.DiskUser(stack.Disk) != next.Names["instance"] {
		t.Fatalf("the move of a free disk: %v, on %q", err, world.fake.DiskUser(stack.Disk))
	}
}

// While an update has two VMs the stack is found by the later one, and a VM that only carries the label is never taken.
func TestCloudGcpFindsTheLaterOfAStacksTwoVms(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	stack, resources := device.createEnclave(t, testCloudGcpBoot("first"))
	device.signIn(t, stack.StackId)
	next, err := device.adapter.NextVm(resources, 11)
	if err != nil {
		t.Fatal(err)
	}
	if err := device.adapter.MakeNextVm(t.Context(), &sidecar.CloudNextVmArgs{
		Next: next, Kind: sidecar.CloudKindAgentsEnclave, MachineType: device.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2").MachineType, Boot: testCloudGcpBoot("eleventh"),
	}); err != nil {
		t.Fatal(err)
	}
	name, zone, err := world.gcp.FindInstance(t.Context(), world.fake.OwnerToken(), testCloudGcpProject, stack.StackId)
	if err != nil || name != stack.Instance+"-11" || zone != testCloudGcpZone {
		t.Fatalf("found %q in %q: %v", name, zone, err)
	}
	for _, edited := range []string{stack.Instance + "-1", stack.Instance + "-02", stack.Instance + "-", stack.Instance + "-2x"} {
		names := stack.NamesForTest()
		names["instance"] = edited
		if _, err := sidecar.CloudGcpStackFromNamesForTest(stack, names); err == nil {
			t.Errorf("the instance name %q was taken", edited)
		}
	}
}

//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The two halves of a Google stack's deletion, against the stand-in that answers as Google's documents say.

package sidecar_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// What costs money goes under this device's own credential, and again without an answer that is another one. The free
// rest waits for the person's sign-in, says so, and is gone after it.
func TestCloudGcpEraseByHalves(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	ctx := t.Context()
	before := world.fake.Resources()
	device.signIn(t, sidecar.Id{})
	stackId, resources := device.createStack(t)
	var eraser sidecar.CloudStackEraser = device.adapter

	if err := eraser.ErasePaid(ctx, resources); err != nil {
		t.Fatal(err)
	}
	billed := func(name string) bool {
		return strings.HasPrefix(name, "instance:") || strings.HasPrefix(name, "disk:")
	}
	if left := world.fake.Resources(); slices.ContainsFunc(left, billed) {
		t.Fatalf("still billed: %q", left)
	}
	_, err := eraser.EraseRest(ctx, resources, nil)
	testCloudGcpRefusedWith(t, "the rest with no sign-in", err, sidecar.CloudCodeSignIn)

	device.signIn(t, stackId)
	for range 2 {
		if err := eraser.ErasePaid(ctx, resources); err != nil {
			t.Fatal(err)
		}
	}
	left, err := eraser.EraseRest(ctx, resources, nil)
	if err != nil || len(left) != 0 {
		t.Fatalf("the rest after the sign-in: %+v, %v", left, err)
	}
	if after := world.fake.Resources(); !slices.Equal(after, before) {
		t.Errorf("left in the project: %q", after)
	}
}

// An image update that was cut off leaves two VMs, and a device that knows only one of them ends both, before the disk.
func TestCloudGcpEraseTakesBothVmsOfAnUpdate(t *testing.T) {
	world := newTestCloudGcpWorld(t)
	device := world.adapterDevice(t, nil)
	mover := sidecar.CloudVmMover(device.adapter)
	ctx := t.Context()
	stack, resources := device.createEnclave(t, testCloudGcpBoot("first"))
	next, err := mover.NextVm(resources, 2)
	if err != nil {
		t.Fatal(err)
	}
	device.signIn(t, stack.StackId)
	if err := mover.MakeNextVm(ctx, &sidecar.CloudNextVmArgs{Next: next, Kind: sidecar.CloudKindAgentsEnclave,
		MachineType: device.plan(t, sidecar.CloudKindAgentsEnclave, "cpu-2").MachineType, Boot: testCloudGcpBoot("second")}); err != nil {
		t.Fatal(err)
	}
	vms := func() int {
		count := 0
		for _, name := range world.fake.Resources() {
			if strings.HasPrefix(name, "instance:") {
				count++
			}
		}
		return count
	}
	if vms() != 2 {
		t.Fatalf("%d VMs while an update runs: %q", vms(), world.fake.Resources())
	}
	device.signIn(t, stack.StackId)
	var eraser sidecar.CloudStackEraser = device.adapter
	if err := eraser.ErasePaid(ctx, resources); err != nil {
		t.Fatal(err)
	}
	for _, name := range world.fake.Resources() {
		if strings.HasPrefix(name, "instance:") || strings.HasPrefix(name, "disk:") {
			t.Errorf("still billed: %s", name)
		}
	}
}

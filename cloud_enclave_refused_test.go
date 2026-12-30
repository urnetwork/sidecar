//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// What a cloud enclave refused at its evidence leaves (cloud_enclave_refused.go; D-ENC-19), by the daemon's cloud.create
// on the cloud enclave world, whose VM answers another nonce than its metadata's: the VM and the empty data disk that
// the very start made both go, and with any one thing in doubt the disk stays and cloud.status says where.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// An enclave world whose VM's evidence is refused.
func newTestCloudRefusedWorld(t *testing.T) *testCloudEnclaveDaemonWorld {
	t.Helper()
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	world.otherNonce = bytes.Repeat([]byte{0x07}, 32)
	return world
}

// The person's confirmed cloud.create, or its rerun for stackId: the words it is refused with.
func (self *testCloudEnclaveDaemonWorld) refused(t *testing.T, stackId *Id) string {
	t.Helper()
	params := testCloudEnclaveCreateParams(CloudKindIndexerEnclave)
	if stackId != nil {
		params = &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: stackId}}
	}
	rpcErr := self.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, params, true, nil)
	if rpcErr == nil || !strings.Contains(rpcErr.Message, CloudCodeEvidence) {
		t.Fatalf("the create: %+v", rpcErr)
	}
	return rpcErr.Message
}

// The one stack the cloud holds and cloud.status of it.
func (self *testCloudEnclaveDaemonWorld) left(t *testing.T) (*testCloudStack, *CloudStackStatus) {
	t.Helper()
	if len(self.adapter.stacks) != 1 {
		t.Fatalf("the cloud holds %d stacks", len(self.adapter.stacks))
	}
	for stackId, stack := range self.adapter.stacks {
		status := &CloudStackStatus{}
		if rpcErr := self.rpc.call(t, DaemonModeControl, DaemonMethodCloudStatus, &DaemonCloudStackParams{StackId: stackId}, false, status); rpcErr != nil {
			t.Fatal(rpcErr)
		}
		return stack, status
	}
	return nil, nil
}

// The world's Sidecar has no config state to read a store's holder from: no device holds one.
type testCloudNoStoreHolder struct {
	cloudWizardNetwork
}

// See cloudWizardNetwork.
func (self *testCloudNoStoreHolder) cloudStoreHolder() (Id, bool, error) {
	return Id{}, false, nil
}

// See cloudWizardNetwork.
func (self *testCloudNoStoreHolder) cloudKeepsStore(sidecarId Id) (bool, error) {
	return false, nil
}

// See cloudWizardNetwork. An enclave that was refused was never named as the network's indexer.
func (self *testCloudNoStoreHolder) cloudEndIndexer(ctx context.Context, record *CloudStackRecord) error {
	return nil
}

// See cloudWizardNetwork.
func (self *testCloudNoStoreHolder) cloudAwaitEnded(ctx context.Context, ended []*bridge.AuthPin) error {
	return nil
}

// The refused start takes away the VM and the disk it made, and says that nothing is left. A rerun is refused at once,
// with nothing asked of the cloud, and the person's delete still takes the stack away.
func TestCloudEnclaveRefusedTakesTheDiskItMade(t *testing.T) {
	world := newTestCloudRefusedWorld(t)
	words := world.refused(t, nil)
	stack, status := world.left(t)
	if stack.disk != nil || stack.state != "gone" || world.adapter.count("delete_vm") != 1 || world.adapter.count("delete_disk") != 1 {
		t.Fatalf("after the refusal: the VM %s, the disk %+v", stack.state, stack.disk)
	}
	if status.Left != nil || strings.Contains(words, stack.resources.Names["disk"]) || !strings.Contains(words, "deleted") {
		t.Fatalf("nothing is left, and the person is told %q and %+v", words, status.Left)
	}
	stackId := status.StackId
	consoles := world.adapter.count("console")
	if again := world.refused(t, &stackId); again != testCloudRefusedNamed(t, words) {
		t.Errorf("a rerun: %q, then %q", words, again)
	}
	if world.adapter.count("console") != consoles || world.adapter.count("delete_vm") != 1 || world.adapter.count("delete_disk") != 1 {
		t.Error("a rerun of a refused start asked the cloud again")
	}
	// Google then refuses the device's own access, which was to the VM and disk alone: no sign-in is asked for that
	world.adapter.failOnce["status"] = cloudRefusal(CloudCodeAccessRemoved, "refused")
	if _, status := world.left(t); status.Vm == nil || status.Vm.State != "gone" {
		t.Errorf("the status without access: %+v", status)
	}
	world.currentWizard().network = &testCloudNoStoreHolder{cloudWizardNetwork: world.currentWizard().network}
	record, err := world.stacks.Read(t.Context(), stackId)
	if err != nil {
		t.Fatal(err)
	}
	// whoever has the network's storage is told that this enclave will never take it
	goneIds, gone := []Id{}, enclaveStoreGone
	t.Cleanup(func() { enclaveStoreGone = gone })
	enclaveStoreGone = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error {
		goneIds = append(goneIds, enclaveId)
		return nil
	}
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudDelete, &DaemonCloudDeleteParams{StackId: stackId}, true, nil); rpcErr != nil {
		t.Fatalf("the delete: %+v", rpcErr)
	}
	if len(world.adapter.stacks) != 0 {
		t.Error("the deleted stack stands")
	}
	if !slices.Equal(goneIds, []Id{*record.Record.EnclaveId}) {
		t.Errorf("the storage's holder was told that %v are gone", goneIds)
	}
}

// The disk stays wherever the record or the cloud leaves a doubt that this start made it and nothing used it, and the
// person is told the cloud, the project, the region and its name, the project in the status alone (I-13).
func TestCloudEnclaveRefusedKeepsAnyOtherDisk(t *testing.T) {
	before := func(edit func(disk *CloudDataDisk)) func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
		return func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.adapter.diskEdit = func(disk *CloudDataDisk, isVmGone bool) { edit(disk) }
		}
	}
	after := func(edit func(disk *CloudDataDisk)) func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
		return func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.adapter.diskEdit = func(disk *CloudDataDisk, isVmGone bool) {
				if isVmGone {
					edit(disk)
				}
			}
		}
	}
	for _, c := range []struct {
		name string
		edit func(t *testing.T, world *testCloudEnclaveDaemonWorld)
		// whether the cloud itself was asked to delete the disk, and refused
		asked int
	}{
		{name: "the disk was there before the start", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) { world.adapter.diskFound = true }},
		{name: "another disk under the name", edit: before(func(disk *CloudDataDisk) { disk.Id = "another" })},
		{name: "no id", edit: before(func(disk *CloudDataDisk) { disk.Id = "" })},
		{name: "not the stack's label", edit: before(func(disk *CloudDataDisk) { disk.IsLabelled = false })},
		{name: "made from a snapshot", edit: before(func(disk *CloudDataDisk) { disk.IsMadeEmpty = false })},
		{name: "not on the VM", edit: before(func(disk *CloudDataDisk) { disk.IsOnVm = false })},
		{name: "on another machine too", edit: before(func(disk *CloudDataDisk) { disk.IsOnOther = true })},
		{name: "taken off a machine before", edit: before(func(disk *CloudDataDisk) { disk.WasDetached = true })},
		{name: "no time of its attachment", edit: before(func(disk *CloudDataDisk) { disk.AttachedAt = time.Time{} })},
		{name: "the cloud doesn't answer", edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.adapter.failOnce["disk"] = errors.New("no answer")
		}},
		{name: "another disk once the VM is gone", edit: after(func(disk *CloudDataDisk) { disk.Id = "another" })},
		{name: "still on the VM", edit: after(func(disk *CloudDataDisk) { disk.IsOnVm = true })},
		{name: "on another machine once the VM is gone", edit: after(func(disk *CloudDataDisk) { disk.IsOnOther = true })},
		{name: "attached again in between", edit: after(func(disk *CloudDataDisk) { disk.AttachedAt = disk.AttachedAt.Add(time.Second) })},
		{name: "the cloud refuses the disk's delete", asked: 1, edit: func(t *testing.T, world *testCloudEnclaveDaemonWorld) {
			world.adapter.failOnce["delete_disk"] = cloudRefusal(CloudCodeConflict, "in use")
		}},
	} {
		world := newTestCloudRefusedWorld(t)
		c.edit(t, world)
		words := world.refused(t, nil)
		stack, status := world.left(t)
		if stack.disk == nil || stack.state != "gone" || world.adapter.count("delete_vm") != 1 || world.adapter.count("delete_disk") != c.asked {
			t.Errorf("%s: the VM %s, the disk %+v, %d deletes of a disk", c.name, stack.state, stack.disk, world.adapter.count("delete_disk"))
		}
		requireTestCloudLeft(t, c.name, words, stack, status, false)
	}
}

// The words of a create whose evidence was refused, which name the check that refused it once. The stack keeps them whole:
// a rerun and cloud.status say the same.
func testCloudRefusedNamed(t *testing.T, words string) string {
	t.Helper()
	const check = " by the check " + AttestTeeCheckBinding
	if strings.Count(words, check) != 1 {
		t.Errorf("the refused create doesn't name its check: %q", words)
	}
	return words
}

// What the person is told is stack's data disk, and its VM where isVmLeft.
func requireTestCloudLeft(t *testing.T, name string, words string, stack *testCloudStack, status *CloudStackStatus, isVmLeft bool) {
	t.Helper()
	resources := stack.resources
	want := CloudStackLeft{Cloud: CloudGcp, Account: resources.Account, Region: resources.Region, Disk: resources.Names["disk"]}
	if isVmLeft {
		want.Vm = resources.Names["instance"]
	}
	if status.Left == nil || *status.Left != want {
		t.Errorf("%s: cloud.status says %+v is left, not %+v", name, status.Left, want)
	}
	// kept with the stack, so a device that didn't run the create says it too
	check := " by the check " + AttestTeeCheckBinding
	if said := testCloudRefusedNamed(t, words); status.Code != CloudCodeEvidence || !strings.Contains(said, status.Message) || !strings.Contains(status.Message, check) {
		t.Errorf("%s: cloud.status says %s %q, the create %q", name, status.Code, status.Message, words)
	}
	for _, part := range []string{"Google Cloud", want.Region, want.Disk, want.Vm} {
		if !strings.Contains(words, part) {
			t.Errorf("%s: %q does not name %q", name, words, part)
		}
	}
	if strings.Contains(words, want.Account) {
		t.Errorf("%s: %q names the project", name, words)
	}
}

// The test adapter less what tells and deletes a disk.
type testCloudAdapterNoDiskDelete struct {
	CloudAdapter
	CloudVmDeleter
}

// An adapter that can't tell what a disk is keeps it.
func TestCloudEnclaveRefusedKeepsTheDiskOfAnAdapterThatCannotTell(t *testing.T) {
	world := newTestCloudRefusedWorld(t)
	world.currentWizard().args.Adapters[CloudGcp] = &testCloudAdapterNoDiskDelete{CloudAdapter: world.adapter, CloudVmDeleter: world.adapter}
	words := world.refused(t, nil)
	stack, status := world.left(t)
	if stack.disk == nil || world.adapter.count("delete_vm") != 1 || world.adapter.count("disk") != 0 {
		t.Errorf("the disk %+v, %d VMs deleted", stack.disk, world.adapter.count("delete_vm"))
	}
	requireTestCloudLeft(t, "no such adapter", words, stack, status, false)
}

// A start whose create's answer was lost finds its stack by the label, which doesn't say who made the disk: it stays.
func TestCloudEnclaveRefusedKeepsTheDiskOfAFoundStack(t *testing.T) {
	world := newTestCloudRefusedWorld(t)
	world.adapter.loseCreateAnswer = errors.New("the answer was lost")
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindIndexerEnclave), true, nil); rpcErr == nil {
		t.Fatal("a lost answer passed")
	}
	var stackId Id
	for id := range world.adapter.stacks {
		stackId = id
	}
	words := world.refused(t, &stackId)
	stack, status := world.left(t)
	if stack.disk == nil || world.adapter.count("create") != 1 || world.adapter.count("delete_vm") != 1 || world.adapter.count("delete_disk") != 0 {
		t.Errorf("the disk %+v, %d creates, %d VMs deleted", stack.disk, world.adapter.count("create"), world.adapter.count("delete_vm"))
	}
	requireTestCloudLeft(t, "a found stack", words, stack, status, false)
}

// A refused VM whose boot line names a sidecar that the network admits keeps its disk. A passed enclave's record no
// longer names the disk as made, so no later refusal takes it either.
func TestCloudEnclaveRefusedKeepsTheDiskOfAnAdmittedSidecar(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	created := &CloudCreateResult{}
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindIndexerEnclave), true, created); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	read, err := world.stacks.Read(t.Context(), created.Record.StackId)
	if err != nil || read.Record.Step != CloudStepEvidence || read.Record.Resources.Names[CloudNameMadeDisk] != "" {
		t.Fatalf("the record past its evidence: %+v, %v", read.Record, err)
	}
	world.logAdmission(t, world.posted(t)[0])

	record := cloneCloudStackRecord(read.Record)
	record.Step = CloudStepEnroll
	record.Resources.Names[CloudNameMadeDisk] = world.adapter.stacks[record.StackId].disk.Id
	wizard := world.currentWizard()
	wizard.dropEnclaveRun(record.StackId)
	vm := &cloudEnclaveStackVm{adapter: world.adapter, deleter: world.adapter, wizard: wizard, record: record}
	if err := vm.DeleteVm(t.Context()); err != nil {
		t.Fatal(err)
	}
	if vm.left != CloudLeftDisk || world.adapter.stacks[record.StackId].disk == nil || world.adapter.count("delete_disk") != 0 {
		t.Errorf("an admitted sidecar's disk: %s is left", vm.left)
	}
}

// A VM that could not be deleted is named beside its disk, which nothing asked to delete; the rerun deletes both.
func TestCloudEnclaveRefusedTellsOfAVmThatStands(t *testing.T) {
	world := newTestCloudRefusedWorld(t)
	world.adapter.failOnce["delete_vm"] = errors.New("no answer")
	words := world.refused(t, nil)
	stack, status := world.left(t)
	if stack.disk == nil || stack.state != "running" || world.adapter.count("delete_disk") != 0 {
		t.Fatalf("the VM %s, the disk %+v", stack.state, stack.disk)
	}
	requireTestCloudLeft(t, "a VM that stands", words, stack, status, true)
	world.refused(t, &status.StackId)
	if stack, status := world.left(t); stack.disk != nil || stack.state != "gone" || status.Left != nil {
		t.Errorf("after the rerun: the VM %s, the disk %+v, left %+v", stack.state, stack.disk, status.Left)
	}
}

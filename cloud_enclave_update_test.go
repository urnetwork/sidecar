//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The image update of an own-cloud enclave (cloud_enclave_update.go) in the restart tests' world, its cloud holding two
// VMs of one stack and the data disk one of them has.

package sidecar

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The policy pins a newer image before the one that runs, and every VM made from now on boots it: its last register
// reads otherwise.
func (self *testCloudEnclaveDaemonWorld) releaseImage() *ComputePolicyProfile {
	own := self.verify.profile
	newer := *own
	copy(self.verify.tdx.body.rtmrs[3][:], bytes.Repeat([]byte{0x47}, len(self.verify.tdx.body.rtmrs[3])))
	newer.Id, newer.GuestVersion, newer.PayloadRootSha256 = own.Id+"-newer", "2027.4.1", strings.Repeat("ab", 32)
	newer.Rtmr3 = hex.EncodeToString(self.verify.tdx.body.rtmrs[3][:])
	self.verify.provider.Profiles = []*ComputePolicyProfile{&newer, own}
	return &newer
}

// Fails t unless the enclave runs as first says: the record, its VM up with the data disk, and no VM of incarnation.
func (self *testCloudEnclaveDaemonWorld) runsAs(t *testing.T, first *CloudStackRecord, incarnation uint64) {
	t.Helper()
	read, err := self.stacks.Read(t.Context(), first.StackId)
	if err != nil || !cloudStackRecordsEqual(read.Record, first) {
		t.Fatalf("the record %+v, %v", read.Record, err)
	}
	if state, disk := self.adapter.vmState(first.Resources); state != "running" || !disk {
		t.Fatalf("the enclave's VM is %q, its disk %t", state, disk)
	}
	next, err := self.adapter.NextVm(first.Resources, incarnation)
	if err != nil {
		t.Fatal(err)
	}
	if state, _ := self.adapter.vmState(next); state != "" && state != "gone" {
		t.Fatalf("the VM of incarnation %d is %q", incarnation, state)
	}
}

// An image update moves the enclave, make before break: under the person's sign-in a second VM boots the newest image as
// the next incarnation while the first runs on with the disk; once it is verified and admitted the first is stopped and
// the disk moved, before the settings go; and then the first incarnation is revoked and its VM deleted. The stack goes on
// with the new VM, under the same enclave id and designation.
func TestCloudEnclaveUpdateMovesToTheNewestImage(t *testing.T) {
	for _, kind := range []string{CloudKindIndexerEnclave, CloudKindAgentsEnclave} {
		world := newTestCloudEnclaveDaemonWorld(t, cloudEnclaveRole(kind))
		first := world.finished(t, kind)
		offered := func(want bool) {
			t.Helper()
			if status, err := world.currentWizard().Status(t.Context(), first.StackId); err != nil || status.Update != want {
				t.Fatalf("%s: the status offers an update: %+v, %v, want %t", kind, status, err, want)
			}
		}
		offered(false)
		newer := world.releaseImage()
		offered(true)
		posted := len(world.posted(t))

		// the kept credential makes nothing: no sign-in, no update
		if _, err := world.currentWizard().Update(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeSignIn {
			t.Fatalf("%s: an update with no sign-in: %v", kind, err)
		}
		world.runsAs(t, first, 2)

		world.adapter.signIn()
		world.enrollNext(t, "second "+kind)
		updated, err := world.currentWizard().Update(t.Context(), first.StackId)
		if err != nil || updated.Pending != "admission" || updated.Record.Prior == nil {
			t.Fatalf("%s: the update: %+v, %v", kind, updated, err)
		}
		record := updated.Record
		bootstrap, err := ParseEnclaveBootstrap(record.Bootstrap, DefaultEnclaveFormatSettings())
		if err != nil || bootstrap.GetImageVersion() != newer.GuestVersion || bootstrap.GetIncarnation() != 2 ||
			!bytes.Equal(bootstrap.GetEnclaveId(), first.EnclaveId.Bytes()) {
			t.Fatalf("%s: B %v, %v", kind, bootstrap, err)
		}
		if booted := world.adapter.created[len(world.adapter.created)-1]; !bytes.Equal(booted.Bootstrap, record.Bootstrap) || !bytes.Equal(booted.Nonce, record.Nonce) {
			t.Fatalf("%s: the next VM booted another B or nonce", kind)
		}
		if sameCloudStackResources(record.Resources, first.Resources) || !sameCloudStackResources(record.Prior.Resources, first.Resources) {
			t.Fatalf("%s: the record's VMs %+v, %+v", kind, record.Resources, record.Prior.Resources)
		}
		// the first incarnation serves on until the second is admitted
		firstState, firstDisk := world.adapter.vmState(first.Resources)
		nextState, nextDisk := world.adapter.vmState(record.Resources)
		if firstState != "running" || !firstDisk || nextState != "running" || nextDisk || world.adapter.count("stop")+world.adapter.count("move_disk") != 0 {
			t.Fatalf("%s: before the admission the VMs are %q (disk %t) and %q (disk %t)", kind, firstState, firstDisk, nextState, nextDisk)
		}
		if posts := world.posted(t); len(posts) != posted+1 || bridge.SignedType(posts[posted].GetType()) != bridge.SignedType_SIGNED_SIDECAR_ADMIT ||
			len(world.takes.seen()) != 1 {
			t.Fatalf("%s: %d posts before the admission", kind, len(posts)-posted)
		}

		finished := world.admitted(t, first.StackId)
		if finished.Prior != nil || finished.Incarnation != 2 || *finished.SidecarId != world.enrolled.SidecarId ||
			!sameCloudStackResources(finished.Resources, record.Resources) || len(world.takes.seen()) != 2 {
			t.Fatalf("%s: the updated enclave %+v after %d settings", kind, finished, len(world.takes.seen()))
		}
		if state, _ := world.adapter.vmState(first.Resources); state != "gone" {
			t.Fatalf("%s: the first VM is %q", kind, state)
		}
		if state, disk := world.adapter.vmState(finished.Resources); state != "running" || !disk {
			t.Fatalf("%s: the updated VM is %q, its disk %t", kind, state, disk)
		}
		// the admission and the revocation alone: the designation stands
		if after := len(world.posted(t)); after != posted+2 {
			t.Fatalf("%s: the update posted %d statements", kind, after-posted)
		}
		world.logRevocation(t, posted+1, *first.SidecarId)
		if standing, err := world.provider.standing(*first.EnclaveId); err != nil || !slices.Equal(standing, []Id{world.enrolled.SidecarId}) {
			t.Fatalf("%s: incarnations %v, %v", kind, standing, err)
		}
		if kind == CloudKindAgentsEnclave {
			read, err := world.files.Read(t.Context(), *first.EnclaveId)
			if err != nil || read.File == nil || len(read.File.Incarnations) != 2 || read.File.Incarnations[1].Step != EnclaveStepRunning {
				t.Fatalf("the member's file %+v, %v", read, err)
			}
		}
		// what runs is the newest now
		offered(false)
		world.adapter.signIn()
		if _, err := world.currentWizard().Update(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeInvalid || !strings.Contains(err.Error(), "newest image already") {
			t.Fatalf("%s: a second update: %v", kind, err)
		}
	}
}

// A cloud whose VMs restart and are deleted, and never move: AWS's.
type testCloudStillAdapter struct {
	CloudAdapter
	CloudVmDeleter
	CloudVmRestarter
}

// No update of a stack that never finished, of the store's holder from a device that may not open the store, on a cloud
// whose adapter cannot move a VM, or on a Google SEV-SNP machine with no signed release to check it by; and while one is
// under way the stack's other acts wait for it.
func TestCloudEnclaveUpdateRefusals(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	wizard := world.currentWizard()
	world.adapter.signIn()
	pending, err := wizard.Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindIndexerEnclave).CloudCreateParams)
	if err != nil {
		t.Fatal(err)
	}
	stackId := pending.Record.StackId
	if _, err := wizard.Update(t.Context(), stackId); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("an unfinished enclave was updated: %v", err)
	}
	first := world.admitted(t, stackId)
	newest := world.releaseImage()
	network := wizard.network
	wizard.network = &testCloudStoreKeeper{cloudWizardNetwork: network, holderId: *first.SidecarId}
	device := wizard.args.Sidecar
	wizard.args.Sidecar = nil
	if _, err := wizard.Update(t.Context(), stackId); CloudErrorCode(err) != CloudCodeNotOffered {
		t.Fatalf("a device that follows no network updated the store's holder: %v", err)
	}
	wizard.args.Sidecar, wizard.network = device, network
	wizard.args.Adapters[CloudGcp] = &testCloudStillAdapter{CloudAdapter: world.adapter, CloudVmDeleter: world.adapter, CloudVmRestarter: world.adapter}
	if _, err := wizard.Update(t.Context(), stackId); CloudErrorCode(err) != CloudCodeNotOffered {
		t.Fatalf("a cloud that moves no VM updated: %v", err)
	}
	wizard.args.Adapters[CloudGcp] = world.adapter
	unpin := testPinShielded(world.verify.provider, newest)
	world.onMachine(t, stackId, "n2d-standard-2")
	release := world.provider.args.Release
	world.provider.args.Release = nil
	if _, err := wizard.Update(t.Context(), stackId); CloudErrorCode(err) != CloudCodeEvidence || !strings.Contains(err.Error(), "no signed measurements") {
		t.Fatalf("an SEV-SNP machine was updated with no release source: %v", err)
	}
	// and with one, whose release lists no measurement for that machine
	world.provider.args.Release = release
	if _, err := wizard.Update(t.Context(), stackId); CloudErrorCode(err) != CloudCodeEvidence || !strings.Contains(err.Error(), "against its signed release") {
		t.Fatalf("an SEV-SNP machine was updated that the release lists nothing for: %v", err)
	}
	unpin()
	world.onMachine(t, stackId, first.MachineType)
	world.runsAs(t, first, 2)

	world.enrollNext(t, "second")
	if updated, err := wizard.Update(t.Context(), stackId); err != nil || updated.Pending != "admission" {
		t.Fatalf("the update: %+v, %v", updated, err)
	}
	if err := wizard.Stop(t.Context(), stackId); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a stop during an update: %v", err)
	}
	if _, err := wizard.Restart(t.Context(), stackId); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a restart during an update: %v", err)
	}
	if _, err := wizard.Resize(t.Context(), stackId, first.Shape, 0); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a resize during an update: %v", err)
	}
	if world.adapter.count("stop")+world.adapter.count("restart")+world.adapter.count("resize") != 0 {
		t.Fatal("an act during the update reached a VM")
	}
}

// A next incarnation whose evidence is refused is never admitted: its VM is deleted, the enclave runs on untouched, and
// the person may update again under the same number.
func TestCloudEnclaveUpdateRefusedEvidenceLeavesTheEnclaveRunning(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.releaseImage()
	posted := len(world.posted(t))
	world.adapter.signIn()
	world.enrollNext(t, "second")
	world.stateLock.Lock()
	world.otherNonce = bytes.Repeat([]byte{0x11}, 32)
	world.stateLock.Unlock()
	refused, err := world.currentWizard().Update(t.Context(), first.StackId)
	if CloudErrorCode(err) != CloudCodeEvidence || refused == nil || !cloudStackRecordsEqual(refused.Record, first) {
		t.Fatalf("the refused update: %+v, %v", refused, err)
	}
	world.runsAs(t, first, 2)
	if len(world.posted(t)) != posted || len(world.takes.seen()) != 1 {
		t.Fatal("a refused incarnation was admitted or given settings")
	}

	world.stateLock.Lock()
	world.otherNonce = nil
	world.stateLock.Unlock()
	world.enrollNext(t, "third")
	if again, err := world.currentWizard().Update(t.Context(), first.StackId); err != nil || again.Pending != "admission" || again.Record.Incarnation != 2 {
		t.Fatalf("the next update: %+v, %v", again, err)
	}
	if finished := world.admitted(t, first.StackId); finished.Incarnation != 2 || *finished.SidecarId != world.enrolled.SidecarId {
		t.Fatalf("the updated enclave %+v", finished)
	}
}

// Nothing is made for an update until the person approves the next incarnation, and one they deny leaves the enclave as
// it runs.
func TestCloudEnclaveUpdateDeniedLeavesTheEnclaveRunning(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.releaseImage()
	invites := world.minter.count()
	approvals := world.approvals
	t.Cleanup(world.admit.sidecar.InstallGate(approvals.gate))
	world.adapter.signIn()
	waiting, err := world.currentWizard().Update(t.Context(), first.StackId)
	if err != nil || waiting.Pending != "approval" || waiting.Record.ApprovalId == nil {
		t.Fatalf("the update: %+v, %v", waiting, err)
	}
	if again, err := world.currentWizard().Update(t.Context(), first.StackId); err != nil || again.Pending != "approval" || *again.Record.ApprovalId != *waiting.Record.ApprovalId {
		t.Fatalf("the update asked twice: %+v, %v", again, err)
	}
	request := approvals.pendingRequest(&ApprovalPendingError{ApprovalId: *waiting.Record.ApprovalId})
	if _, err := approvals.inbox.Receive(t.Context(), approvals.decision(request, approvals.spend.phone,
		protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)); err != nil {
		t.Fatal(err)
	}
	denied, err := world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &first.StackId})
	if CloudErrorCode(err) != CloudCodeDenied || denied == nil || !cloudStackRecordsEqual(denied.Record, first) {
		t.Fatalf("the denied update: %+v, %v", denied, err)
	}
	world.runsAs(t, first, 2)
	if world.adapter.count("make_next")+world.adapter.count("delete_vm") != 0 || world.minter.count() != invites {
		t.Fatal("an update no one approved reached the cloud")
	}
}

// The guest mounts its disk as it takes its settings, so none go before the disk has moved. An update cut off there
// cannot go back, since the first VM is given up, and with its memory gone cannot go on, since the nonce is spent: the
// person updates again, which revokes the incarnation cut off, deletes its VM and moves the disk to the third.
func TestCloudEnclaveUpdateCutOffAtTheDiskTakesTheNextNumber(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.releaseImage()
	posted := len(world.posted(t))
	world.adapter.signIn()
	world.enrollNext(t, "second")
	secondId := world.enrolled.SidecarId
	updated, err := world.currentWizard().Update(t.Context(), first.StackId)
	if err != nil || updated.Pending != "admission" {
		t.Fatalf("the update: %+v, %v", updated, err)
	}
	second := updated.Record
	world.logAdmission(t, world.posted(t)[posted])
	world.adapter.stateLock.Lock()
	world.adapter.failOnce["move_disk"] = cloudRefusal(CloudCodeRefused, "a synthetic refusal of the move")
	world.adapter.stateLock.Unlock()
	cut, err := world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &first.StackId})
	if CloudErrorCode(err) != CloudCodeRefused || cut == nil || cut.Record.Prior == nil || !cut.Record.Prior.Taken {
		t.Fatalf("the update whose disk stayed: %+v, %v", cut, err)
	}
	if len(world.takes.seen()) != 1 {
		t.Fatal("settings went to a VM without the disk")
	}

	world.rebuild(t)
	if _, err := world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &first.StackId}); CloudErrorCode(err) != CloudCodeEvidence ||
		!strings.Contains(err.Error(), "update it again") {
		t.Fatalf("an interrupted update went on: %v", err)
	}
	world.adapter.signIn()
	world.enrollNext(t, "third")
	again, err := world.currentWizard().Update(t.Context(), first.StackId)
	if err != nil || again.Pending != "admission" || again.Record.Incarnation != 3 || again.Record.Prior.SidecarId != *first.SidecarId ||
		!sameCloudStackResources(again.Record.Prior.Resources, first.Resources) {
		t.Fatalf("the second update: %+v, %v", again, err)
	}
	if state, _ := world.adapter.vmState(second.Resources); state != "gone" {
		t.Fatalf("the VM of the update cut off is %q", state)
	}
	world.logRevocation(t, posted+1, secondId)
	finished := world.admitted(t, first.StackId)
	if finished.Incarnation != 3 || finished.Prior != nil || len(world.takes.seen()) != 2 {
		t.Fatalf("the enclave after two updates: %+v", finished)
	}
	if state, disk := world.adapter.vmState(finished.Resources); state != "running" || !disk {
		t.Fatalf("its VM is %q, its disk %t", state, disk)
	}
}

// A restart cut off after its evidence takes the next number, and once the policy stops pinning the VM's image no
// restart may. The card then offers the update, which takes over from that restart: the VM it left gives the disk up to
// one of the newest image.
func TestCloudEnclaveUpdateTakesOverFromARestartWhoseImageEnded(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	posted := len(world.posted(t))
	world.enrollNext(t, "second")
	secondId := world.enrolled.SidecarId
	if restarted, err := world.currentWizard().Restart(t.Context(), first.StackId); err != nil || restarted.Pending != "admission" {
		t.Fatalf("the restart: %+v, %v", restarted, err)
	}
	world.logRevocation(t, posted, *first.SidecarId)
	world.logAdmission(t, world.posted(t)[posted+1])
	world.rebuild(t)
	offered := func(want bool) {
		t.Helper()
		if status, err := world.currentWizard().Status(t.Context(), first.StackId); err != nil || status.Update != want {
			t.Fatalf("the status offers an update: %+v, %v, want %t", status, err, want)
		}
	}

	// while its image is the newest, the restart is the way on
	world.adapter.signIn()
	offered(false)
	if _, err := world.currentWizard().Update(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("an update took a restart over that could end: %v", err)
	}
	newer := world.releaseImage()
	world.verify.provider.Profiles = []*ComputePolicyProfile{newer}
	if _, err := world.currentWizard().Restart(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeEvidence {
		t.Fatalf("an unpinned image started: %v", err)
	}
	offered(true)

	world.enrollNext(t, "third")
	updated, err := world.currentWizard().Update(t.Context(), first.StackId)
	if err != nil || updated.Pending != "admission" || updated.Record.Incarnation != 3 || !sameCloudStackResources(updated.Record.Prior.Resources, first.Resources) {
		t.Fatalf("the update: %+v, %v", updated, err)
	}
	world.logRevocation(t, posted+2, secondId)
	finished := world.admitted(t, first.StackId)
	if finished.Prior != nil || finished.Incarnation != 3 || *finished.SidecarId != world.enrolled.SidecarId {
		t.Fatalf("the updated enclave %+v", finished)
	}
	if state, _ := world.adapter.vmState(first.Resources); state != "gone" {
		t.Fatalf("the first VM is %q", state)
	}
	if state, disk := world.adapter.vmState(finished.Resources); state != "running" || !disk {
		t.Fatalf("the updated VM is %q, its disk %t", state, disk)
	}
	if standing, err := world.provider.standing(*first.EnclaveId); err != nil || !slices.Equal(standing, []Id{world.enrolled.SidecarId}) {
		t.Fatalf("incarnations %v, %v", standing, err)
	}
}

// The store moves to the enclave while its update is under way: found before the next VM is made, which leaves the
// enclave as it runs, and again before the first VM gives its disk up, where the update waits for the store to move on.
func TestCloudEnclaveUpdateFindsAStoreThatCameMeanwhile(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	first := world.finished(t, CloudKindIndexerEnclave)
	world.releaseImage()
	world.adapter.signIn()
	wizard := world.currentWizard()
	network := wizard.network
	wizard.network = world.storeArrives(t, network, first)
	refused, err := wizard.Update(t.Context(), first.StackId)
	if CloudErrorCode(err) != CloudCodeHoldsStore || refused == nil || !cloudStackRecordsEqual(refused.Record, first) || world.adapter.count("make_next") != 0 {
		t.Fatalf("the update of the store's new holder: %+v, %v", refused, err)
	}
	world.runsAs(t, first, 2)

	wizard.network = network
	posted := len(world.posted(t))
	world.enrollNext(t, "second")
	if updated, err := wizard.Update(t.Context(), first.StackId); err != nil || updated.Pending != "admission" {
		t.Fatalf("the update: %+v, %v", updated, err)
	}
	world.logAdmission(t, world.posted(t)[posted])
	wizard.network = &testCloudStoreKeeper{cloudWizardNetwork: network, holderId: *first.SidecarId}
	waiting, err := wizard.Create(t.Context(), &CloudCreateParams{StackId: &first.StackId})
	if CloudErrorCode(err) != CloudCodeHoldsStore || waiting == nil || waiting.Record.Prior == nil || waiting.Record.Prior.Taken {
		t.Fatalf("the update that found the store: %+v, %v", waiting, err)
	}
	if state, disk := world.adapter.vmState(first.Resources); state != "running" || !disk {
		t.Fatalf("the store's VM is %q, its disk %t", state, disk)
	}
	wizard.network = network
	if finished, err := wizard.Create(t.Context(), &CloudCreateParams{StackId: &first.StackId}); err != nil || finished.Record.Step != CloudStepDesignate {
		t.Fatalf("the update once the store moved on: %+v, %v", finished, err)
	}
}

// A try cut off while its VM was made left one the kept credential may not see. Denying the next try deletes it under the
// person's sign-in alone, and says so without one, so no VM runs on unseen.
func TestCloudEnclaveUpdateDeniedDeletesAnEarlierTrysVmUnderTheSignIn(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.releaseImage()
	world.adapter.signIn()
	world.enrollNext(t, "second")
	world.adapter.stateLock.Lock()
	world.adapter.failOnce["console"] = cloudRefusal(CloudCodeUnavailable, "a synthetic lost answer")
	world.adapter.stateLock.Unlock()
	if _, err := world.currentWizard().Update(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeUnavailable {
		t.Fatalf("the first try: %v", err)
	}
	left := world.stackRecord(t, first.StackId).Resources
	if state, _ := world.adapter.vmState(left); state != "running" || sameCloudStackResources(left, first.Resources) {
		t.Fatalf("the first try's VM is %q", state)
	}
	world.rebuild(t)
	world.askPerson(t)
	waiting, err := world.currentWizard().Update(t.Context(), first.StackId)
	if err != nil || waiting.Pending != "approval" {
		t.Fatalf("the next try: %+v, %v", waiting, err)
	}
	world.decide(t, waiting, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY)
	world.adapter.stateLock.Lock()
	world.adapter.signedIn = false
	world.adapter.stateLock.Unlock()
	resume := &CloudCreateParams{StackId: &first.StackId}
	if _, err := world.currentWizard().Create(t.Context(), resume); CloudErrorCode(err) != CloudCodeSignIn || world.stackRecord(t, first.StackId).Prior == nil {
		t.Fatalf("the denied try with no sign-in: %v", err)
	}
	world.adapter.signIn()
	denied, err := world.currentWizard().Create(t.Context(), resume)
	if CloudErrorCode(err) != CloudCodeDenied || denied == nil || !cloudStackRecordsEqual(denied.Record, first) {
		t.Fatalf("the denied try: %+v, %v", denied, err)
	}
	if state, _ := world.adapter.vmState(left); state != "gone" {
		t.Fatalf("the first try's VM is %q after the denial", state)
	}
}

// Deleting a stack whose update is under way ends each incarnation that stands and takes both VMs and the record, in the
// person's one act: Stop refuses such an enclave, and no list of devices shows it to revoke. So it goes while the update
// waits for its admission, on a device that did not make the stack and so cannot go on with the update, and once the
// first VM is given up, when the update cannot be left any more.
func TestCloudEnclaveDeleteDuringAnUpdateTakesBothVms(t *testing.T) {
	for _, c := range []struct {
		name        string
		otherDevice bool
		taken       bool
	}{
		{name: "waiting for its admission"},
		{name: "on another device", otherDevice: true},
		{name: "with the first VM given up", taken: true},
	} {
		world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
		t.Cleanup(world.admit.sidecar.InstallAuthority(&testCloudEnclaveAdmissions{
			testCloudEnclaveAuthority: &testCloudEnclaveAuthority{testActAuthority: newTestActAuthority(), net: world.admit.net},
		}))
		first := world.finished(t, CloudKindAgentsEnclave)
		world.releaseImage()
		posted := len(world.posted(t))
		world.adapter.signIn()
		world.enrollNext(t, "second")
		stands := []Id{*first.SidecarId}
		if updated, err := world.currentWizard().Update(t.Context(), first.StackId); err != nil || updated.Pending != "admission" {
			t.Fatalf("%s: the update: %+v, %v", c.name, updated, err)
		}
		if c.taken {
			world.logAdmission(t, world.posted(t)[posted])
			stands = append(stands, world.enrolled.SidecarId)
			world.adapter.stateLock.Lock()
			world.adapter.failOnce["move_disk"] = cloudRefusal(CloudCodeRefused, "a synthetic refusal of the move")
			world.adapter.stateLock.Unlock()
			cut, err := world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &first.StackId})
			if CloudErrorCode(err) != CloudCodeRefused || cut == nil || cut.Record.Prior == nil || !cut.Record.Prior.Taken {
				t.Fatalf("%s: the update whose disk stayed: %+v, %v", c.name, cut, err)
			}
		}
		if c.otherDevice {
			read, err := world.stacks.Read(t.Context(), first.StackId)
			if err != nil {
				t.Fatal(err)
			}
			record := cloneCloudStackRecord(read.Record)
			record.CreatorSidecarId = NewId()
			if _, err := world.stacks.Write(t.Context(), read, record); err != nil {
				t.Fatal(err)
			}
			if _, err := world.currentWizard().Update(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeInvalid {
				t.Fatalf("%s: the update went on: %v", c.name, err)
			}
		}
		if err := world.currentWizard().Stop(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeConflict {
			t.Fatalf("%s: the stop: %v", c.name, err)
		}
		posted = len(world.posted(t))
		if err := world.currentWizard().Delete(t.Context(), first.StackId, false); err != nil {
			t.Fatalf("%s: the delete: %v", c.name, err)
		}
		revoked := []Id{}
		for _, signed := range world.posted(t)[posted:] {
			if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
				continue
			}
			revoke := &bridge.SidecarRevoke{}
			postedBody(t, signed, revoke)
			sidecarId, err := IdFromBytes(revoke.GetSidecarId())
			if err != nil {
				t.Fatal(err)
			}
			revoked = append(revoked, sidecarId)
		}
		if len(revoked) != len(stands) || slices.ContainsFunc(stands, func(sidecarId Id) bool { return !slices.Contains(revoked, sidecarId) }) {
			t.Fatalf("%s: revoked %v of %v", c.name, revoked, stands)
		}
		if world.adapter.count("delete_vm") != 1 || world.adapter.count("delete") != 1 || len(world.adapter.stacks)+len(world.adapter.nextVms) != 0 {
			t.Fatalf("%s: left after the delete: %d stacks, %d next VMs", c.name, len(world.adapter.stacks), len(world.adapter.nextVms))
		}
		if _, err := world.currentWizard().Status(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeUnknownStack {
			t.Fatalf("%s: the deleted stack's record: %v", c.name, err)
		}
	}
}

// The daemon's cloud.update answers at once and runs the steps itself, as cloud.restart does.
func TestCloudDaemonUpdateRunsInTheBackground(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.releaseImage()
	world.adapter.signIn()
	world.enrollNext(t, "second")
	answer := &CloudCreateResult{}
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudUpdate, &DaemonCloudStackParams{StackId: first.StackId}, true, answer); rpcErr != nil {
		t.Fatalf("cloud.update: %+v", rpcErr)
	}
	if !answer.Running || answer.Record.Incarnation != 2 || answer.Record.Step != CloudStepNone {
		t.Fatalf("cloud.update answered %+v", answer)
	}
	world.rpc.daemon.cloudCreates.Wait()
	status, err := world.currentWizard().Status(context.Background(), first.StackId)
	if err != nil || status.Running || status.Pending != "admission" || *status.Record.SidecarId != world.enrolled.SidecarId {
		t.Fatalf("the update in the background: %+v, %v", status, err)
	}
}

// A refused update leaves the enclave running, and the status says both: the refusal, and the VM that runs beside the
// offer of another try. A cloud that does not answer takes the VM's state away and never the refusal.
func TestCloudStatusKeepsTheVmBesideARefusedUpdate(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.releaseImage()
	world.adapter.signIn()
	world.enrollNext(t, "second")
	world.stateLock.Lock()
	world.otherNonce = bytes.Repeat([]byte{0x11}, 32)
	world.stateLock.Unlock()
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudUpdate, &DaemonCloudStackParams{StackId: first.StackId}, true, &CloudCreateResult{}); rpcErr != nil {
		t.Fatalf("cloud.update: %+v", rpcErr)
	}
	world.rpc.daemon.cloudCreates.Wait()
	status, err := world.currentWizard().Status(t.Context(), first.StackId)
	if err != nil || status.Running || status.Code != CloudCodeEvidence || !cloudStackRecordsEqual(status.Record, first) ||
		status.Vm == nil || status.Vm.State != "running" || !status.Update {
		t.Fatalf("after a refused update: %+v, %v", status, err)
	}
	world.adapter.stateLock.Lock()
	world.adapter.failOnce["status"] = errors.New("synthetic silence")
	world.adapter.stateLock.Unlock()
	status, err = world.currentWizard().Status(t.Context(), first.StackId)
	if err != nil || status.Code != CloudCodeEvidence || status.Vm != nil {
		t.Fatalf("while the cloud does not answer: %+v, %v", status, err)
	}
}

// A device's credential keeps the VM's name of its sign-in, so after an update made on another device it still names the
// stack; any other name apart, or a VM that is not the stack's, is another stack's.
func TestCloudGcpCredentialNamesTheStackAfterAnUpdate(t *testing.T) {
	stackId := NewId()
	names := newCloudGcpStack(stackId, "synthetic-project", "123456789012", "us-central1", "us-central1-a").names()
	changed := func(role string, name string) map[string]string {
		edited := newCloudGcpStack(stackId, "synthetic-project", "123456789012", "us-central1", "us-central1-a").names()
		edited[role] = name
		return edited
	}
	if !cloudGcpSameStack(stackId, names, names) || !cloudGcpSameStack(stackId, names, changed(cloudGcpNameInstance, cloudGcpNextInstance(stackId, 2))) {
		t.Fatal("a stack is not itself after an update")
	}
	for _, other := range []map[string]string{
		changed(cloudGcpNameInstance, "someone-elses-vm"),
		changed(cloudGcpNameInstance, cloudGcpNextInstance(stackId, 1)),
		changed(cloudGcpNameInstance, cloudGcpNextInstance(NewId(), 2)),
		changed(cloudGcpNameInstanceRole, "another-role"),
		{},
	} {
		if cloudGcpSameStack(stackId, names, other) {
			t.Fatalf("another stack's names passed: %v", other)
		}
	}
}

// A cloud whose price goes up once an update was approved: from the second plan on.
type testCloudPriceRise struct {
	*testCloudAdapter
	planCount *int
}

// The plan at the price of the moment.
func (self testCloudPriceRise) Plan(ctx context.Context, args *CloudPlanArgs) (*CloudPlan, error) {
	plan, err := self.testCloudAdapter.Plan(ctx, args)
	if *self.planCount += 1; err == nil && 1 < *self.planCount {
		plan.Price.VmNanoUsdPerHour += 1
	}
	return plan, err
}

// A price that changes between an update's approval and its next VM ends the update: no VM is made at a price nobody
// approved, and the enclave runs on as it was.
func TestCloudEnclaveUpdateAtAnotherPriceLeavesTheEnclaveRunning(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.releaseImage()
	world.adapter.signIn()
	wizard := world.currentWizard()
	wizard.args.Adapters[CloudGcp] = testCloudPriceRise{testCloudAdapter: world.adapter, planCount: new(int)}
	refused, err := wizard.Update(t.Context(), first.StackId)
	if CloudErrorCode(err) != CloudCodeInvalid || !strings.Contains(err.Error(), "no longer the one that was approved") || refused == nil ||
		!cloudStackRecordsEqual(refused.Record, first) {
		t.Fatalf("the update at another price: %+v, %v", refused, err)
	}
	world.runsAs(t, first, 2)
}

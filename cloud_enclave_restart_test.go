//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The restart of an own-cloud enclave (cloud_enclave_restart.go) in the create tests' world: a fake Google Cloud whose
// VM keeps its console over a restart, the synthetic TDX world's evidence for the B and nonce each boot was given, and
// the enclave net as the network's log.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The stack of an enclave of kind that runs, its admission and designation in the network's log.
func (self *testCloudEnclaveDaemonWorld) finished(t *testing.T, kind string) *CloudStackRecord {
	t.Helper()
	// a guest writes its evidence and then its boot line, which the adapter's first boot writes before it
	self.adapter.enclaveConsole = func(args *CloudCreateArgs) []byte {
		return append(self.boot(args), testCloudBootLineWith(self.adapter.vmSidecarId, self.adapter.vmSafety)...)
	}
	created, err := self.currentWizard().Create(t.Context(), &testCloudEnclaveCreateParams(kind).CloudCreateParams)
	if err != nil || created.Pending != "admission" {
		t.Fatalf("the create: %+v, %v", created, err)
	}
	return self.admitted(t, created.Record.StackId)
}

// The stack's create or restart gone on with once the log holds the admission the device posted last, to its end.
func (self *testCloudEnclaveDaemonWorld) admitted(t *testing.T, stackId Id) *CloudStackRecord {
	t.Helper()
	posts := self.posted(t)
	self.logAdmission(t, posts[len(posts)-1])
	finished, err := self.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &stackId})
	if err != nil || finished.Pending != "" || finished.Record.Step != CloudStepDesignate {
		t.Fatalf("the create after its admission: %+v, %v", finished, err)
	}
	for _, signed := range self.posted(t)[len(posts):] {
		if bridge.SignedType(signed.GetType()) != bridge.SignedType_SIGNED_INDEXER_SET {
			continue
		}
		designation := &protocol.IndexerSet{}
		postedBody(t, signed, designation)
		designation.Header = self.admit.net.header()
		self.admit.net.mustPost(self.admit.device, bridge.SignedType_SIGNED_INDEXER_SET, designation)
	}
	return finished.Record
}

// Has the world's device know that its network uses store, as a device does soon after its start. One that doesn't keeps a
// deleted enclave on its list, since a holder that waits for that enclave has still to be told.
func (self *testCloudEnclaveDaemonWorld) usesStore(store StorageStoreRef) {
	tracker := self.admit.sidecar.storeTracker()
	tracker.stateLock.Lock()
	defer tracker.stateLock.Unlock()
	tracker.inUse, tracker.initialized, tracker.provisional = store, true, false
}

// Has the world's device keep from before its start that first's enclave has its network's storage, as newTestReopenCloud's
// does. The log is that enclave's too, and what the device files is taken there: the world's posts.
func (self *testCloudEnclaveDaemonWorld) enclaveHasStore(first *CloudStackRecord) {
	self.t.Helper()
	if err := self.admit.sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoreInUse = &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: first.SidecarId}
	}); err != nil {
		self.t.Fatal(err)
	}
}

// The stack's record names machineType from here on.
func (self *testCloudEnclaveDaemonWorld) onMachine(t *testing.T, stackId Id, machineType string) {
	t.Helper()
	read, err := self.stacks.Read(t.Context(), stackId)
	if err != nil {
		t.Fatal(err)
	}
	record := cloneCloudStackRecord(read.Record)
	record.MachineType = machineType
	if _, err := self.stacks.Write(t.Context(), read, record); err != nil {
		t.Fatal(err)
	}
}

// The VM's next boot enrolls as another sidecar, which label names.
func (self *testCloudEnclaveDaemonWorld) enrollNext(t *testing.T, label string) {
	t.Helper()
	binding := self.enroll(t, label)
	enrolledId := self.enrolled.SidecarId
	self.transport.identities[enrolledId.String()] = &sidecarIdentityReply{
		SidecarId: &enrolledId, IdentityPublicKey: self.record.IdentityPublicKey, IdentityAlg: configIdentityAlgDouble, Status: "active",
		Binding: self.record.Binding, Bindings: [][]byte{self.record.Binding},
	}
	self.clientId = binding.ClientId
	self.adapter.vmSidecarId, self.adapter.vmSafety = enrolledId, self.enrolled.SafetyNumber
}

// The network takes the revocation the device posted at index, naming sidecarId.
func (self *testCloudEnclaveDaemonWorld) logRevocation(t *testing.T, index int, sidecarId Id) {
	t.Helper()
	posts := self.posted(t)
	if len(posts) <= index || bridge.SignedType(posts[index].GetType()) != bridge.SignedType_SIGNED_SIDECAR_REVOKE {
		t.Fatalf("post %d of %d is no revocation", index, len(posts))
	}
	revoke := &bridge.SidecarRevoke{}
	postedBody(t, posts[index], revoke)
	if !bytes.Equal(revoke.GetSidecarId(), sidecarId.Bytes()) || revoke.GetReason() != bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED {
		t.Fatalf("the revocation %v", revoke)
	}
	revoke.Header = self.admit.net.header()
	self.admit.net.mustPost(self.admit.device, bridge.SignedType_SIGNED_SIDECAR_REVOKE, revoke)
}

// A restart is the next incarnation on the same VM: a B of number 2 on the image the VM has, a nonce and an invite of
// its own; the first incarnation revoked before the VM boots them; the evidence and boot line read past what the first
// boot left on the console; and the new sidecar admitted and given its settings, an agents' enclave's file holding both
// incarnations and an indexer enclave's designation standing as it was.
func TestCloudEnclaveRestartIsTheNextIncarnation(t *testing.T) {
	for _, kind := range []string{CloudKindIndexerEnclave, CloudKindAgentsEnclave} {
		role := cloudEnclaveRole(kind)
		world := newTestCloudEnclaveDaemonWorld(t, role)
		first := world.finished(t, kind)
		posted, invites := len(world.posted(t)), world.minter.count()
		if kind == CloudKindAgentsEnclave {
			// its sponsor approved a direct for the incarnation that runs
			read, err := world.files.Read(t.Context(), *first.EnclaveId)
			if err != nil || read.File == nil {
				t.Fatalf("the member's file %+v, %v", read, err)
			}
			read.File.Egress, read.File.EgressOffEffectKey = string(EnclaveEgressDirect), strings.Repeat("5e", 32)
			if _, err := world.files.Write(t.Context(), read, read.File); err != nil {
				t.Fatal(err)
			}
		}

		world.enrollNext(t, "second "+kind)
		restarted, err := world.currentWizard().Restart(t.Context(), first.StackId)
		if err != nil || restarted.Pending != "admission" || restarted.Record.Prior == nil {
			t.Fatalf("%s: the restart: %+v, %v", kind, restarted, err)
		}
		record := restarted.Record
		boots := world.adapter.restarted
		if len(boots) != 1 || !bytes.Equal(boots[0].Bootstrap, record.Bootstrap) || !bytes.Equal(boots[0].Nonce, record.Nonce) ||
			bytes.Equal(record.Nonce, first.Nonce) || boots[0].Invite == "" || world.minter.count() != invites+1 ||
			world.adapter.count("create") != 1 || world.adapter.count("delete_vm") != 0 {
			t.Fatalf("%s: the VM booted with %+v", kind, boots)
		}
		bootstrap, err := ParseEnclaveBootstrap(record.Bootstrap, DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		before, err := ParseEnclaveBootstrap(first.Bootstrap, DefaultEnclaveFormatSettings())
		if err != nil {
			t.Fatal(err)
		}
		if bootstrap.GetIncarnation() != 2 || record.Incarnation != 2 || !bytes.Equal(bootstrap.GetEnclaveId(), before.GetEnclaveId()) ||
			bootstrap.GetImageVersion() != before.GetImageVersion() {
			t.Fatalf("%s: B %v", kind, bootstrap)
		}
		action, err := ParseStoredCanonicalAction(record.EnclaveAction)
		if err != nil || action.Action.GetEnclave().GetIncarnation() != 2 || bytes.Equal(record.EnclaveAction, first.EnclaveAction) {
			t.Fatalf("%s: the approved start %v, %v", kind, action, err)
		}
		if record.SidecarId == nil || *record.SidecarId != world.enrolled.SidecarId || *record.SidecarId == *first.SidecarId {
			t.Fatalf("%s: the VM's sidecar %v", kind, record.SidecarId)
		}
		world.logRevocation(t, posted, *first.SidecarId)

		finished := world.admitted(t, first.StackId)
		if finished.Prior != nil || finished.Incarnation != 2 || len(world.takes.seen()) != 2 ||
			!bytes.Equal(world.takes.seen()[1].GetSidecarId(), world.enrolled.SidecarId.Bytes()) {
			t.Fatalf("%s: the restarted enclave %+v after %d settings", kind, finished, len(world.takes.seen()))
		}
		standing, err := world.provider.standing(*first.EnclaveId)
		if err != nil || !slices.Equal(standing, []Id{world.enrolled.SidecarId}) {
			t.Fatalf("%s: incarnations %v, %v", kind, standing, err)
		}
		if kind == CloudKindIndexerEnclave {
			// the revocation and the admission: the designation names the enclave and is not signed again
			if after := len(world.posted(t)); after != posted+2 {
				t.Fatalf("the restart posted %d statements", after-posted)
			}
			continue
		}
		read, err := world.files.Read(t.Context(), *first.EnclaveId)
		if err != nil || read.File == nil || len(read.File.Incarnations) != 2 {
			t.Fatalf("the member's file %+v, %v", read, err)
		}
		if last := read.File.Incarnations[1]; last.Incarnation != 2 || last.Step != EnclaveStepRunning || *last.SidecarId != world.enrolled.SidecarId ||
			read.File.Name != first.Name {
			t.Fatalf("the member's file's last incarnation %+v", last)
		}
		if read.File.Egress != string(EnclaveEgressAuto) || read.File.EgressOffEffectKey != "" {
			t.Fatalf("the direct outlived its incarnation: %s, %q", read.File.Egress, read.File.EgressOffEffectKey)
		}
	}
}

// Nothing is asked of the cloud or signed for a restart until the person approves it. One they deny leaves the record,
// the VM and the incarnation that runs as they were, and the next restart asks again.
func TestCloudEnclaveRestartDeniedLeavesTheEnclaveRunning(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	posted, invites := len(world.posted(t)), world.minter.count()
	approvals := world.approvals
	t.Cleanup(world.admit.sidecar.InstallGate(approvals.gate))

	waiting, err := world.currentWizard().Restart(t.Context(), first.StackId)
	if err != nil || waiting.Pending != "approval" || waiting.Record.ApprovalId == nil {
		t.Fatalf("the restart: %+v, %v", waiting, err)
	}
	again, err := world.currentWizard().Restart(t.Context(), first.StackId)
	if err != nil || again.Pending != "approval" || *again.Record.ApprovalId != *waiting.Record.ApprovalId ||
		!bytes.Equal(again.Record.Nonce, waiting.Record.Nonce) {
		t.Fatalf("the restart asked twice: %+v, %v", again, err)
	}
	request := approvals.pendingRequest(&ApprovalPendingError{ApprovalId: *waiting.Record.ApprovalId})
	if _, err := approvals.inbox.Receive(t.Context(), approvals.decision(request, approvals.spend.phone,
		protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_DENY, 0)); err != nil {
		t.Fatal(err)
	}
	denied, err := world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &first.StackId})
	if CloudErrorCode(err) != CloudCodeDenied || denied == nil || !cloudStackRecordsEqual(denied.Record, first) {
		t.Fatalf("the denied restart: %+v, %v", denied, err)
	}
	if world.adapter.count("restart")+world.adapter.count("stop") != 0 || world.minter.count() != invites || len(world.posted(t)) != posted {
		t.Fatal("a restart no one approved reached the VM or the log")
	}
	next, err := world.currentWizard().Restart(t.Context(), first.StackId)
	if err != nil || next.Pending != "approval" || *next.Record.ApprovalId == *waiting.Record.ApprovalId {
		t.Fatalf("the next restart: %+v, %v", next, err)
	}
}

// The enclave that holds the network's store is restarted only from an Owner's device that is not suspended, since no
// other opens the store again; and a plain cloud indexer, which starts as itself, or an enclave whose create never
// finished, never is. Nothing is written, minted or asked of the cloud.
func TestCloudEnclaveRestartRefusals(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	wizard := world.currentWizard()
	pending, err := wizard.Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindIndexerEnclave).CloudCreateParams)
	if err != nil {
		t.Fatal(err)
	}
	stackId := pending.Record.StackId
	if _, err := wizard.Restart(t.Context(), stackId); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("an unfinished enclave restarted: %v", err)
	}
	finished := world.admitted(t, stackId)
	wizard.network = &testCloudStoreKeeper{cloudWizardNetwork: wizard.network, holderId: *finished.SidecarId}
	net := world.admit.net
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: world.admit.device.sidecarId.Bytes(), SuspendId: aclTestSuspendId("the device was lost"),
	})
	if _, err := wizard.Restart(t.Context(), stackId); CloudErrorCode(err) != EnclaveStoreRefusedSigner {
		t.Fatalf("a suspended device restarted the store's holder: %v", err)
	}
	read, err := world.stacks.Read(t.Context(), stackId)
	if err != nil || !cloudStackRecordsEqual(read.Record, finished) || world.adapter.count("restart")+world.adapter.count("start") != 0 {
		t.Fatalf("a refused restart changed the stack: %+v, %v", read.Record, err)
	}

	plain := newTestCloudWizardWorld(t)
	made, err := plain.wizard.Create(t.Context(), testCloudCreateParams())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.wizard.Restart(t.Context(), made.Record.StackId); CloudErrorCode(err) != CloudCodeInvalid {
		t.Fatalf("a cloud indexer took an incarnation: %v", err)
	}
}

// The network with holderId's sidecar as the store's holder.
type testCloudStoreKeeper struct {
	cloudWizardNetwork
	holderId Id
}

// Whether the sidecar is the holder.
func (self *testCloudStoreKeeper) cloudKeepsStore(sidecarId Id) (bool, error) {
	return sidecarId == self.holderId, nil
}

// A policy that no longer pins the image on the VM's boot disk starts it no more, and an enclave whose policy pins a
// newer image beside its own starts again on its own, whose measurements the VM will show. Nor does an SEV-SNP machine of
// Google's start where the signed release doesn't measure it, or for a device with no signed release to check it by.
func TestCloudEnclaveRestartKeepsTheVmsImage(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	own := world.verify.profile
	newer := *own
	newer.Id, newer.GuestVersion, newer.PayloadRootSha256 = own.Id+"-newer", "2027.9.9", strings.Repeat("ab", 32)
	world.verify.provider.Profiles = []*ComputePolicyProfile{&newer, own}
	bootstrap, _, err := world.provider.NewBootstrap(&CloudEnclaveBootstrapArgs{
		Cloud: CloudGcp, Role: protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS, EnclaveId: *first.EnclaveId, Incarnation: 2, Current: first.Bootstrap,
	})
	if err != nil {
		t.Fatal(err)
	}
	if parsed, err := ParseEnclaveBootstrap(bootstrap, DefaultEnclaveFormatSettings()); err != nil || parsed.GetImageVersion() != own.GuestVersion || parsed.GetIncarnation() != 2 {
		t.Fatalf("B %v, %v", parsed, err)
	}
	// this device could not check what the image shows on Google's SEV-SNP machines
	unpin := testPinShielded(world.verify.provider, own)
	world.onMachine(t, first.StackId, "n2d-standard-2")
	if _, err := world.currentWizard().Restart(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeEvidence ||
		!strings.Contains(err.Error(), "could not check the enclave's image") {
		t.Fatalf("an SEV-SNP machine that the release doesn't measure started: %v", err)
	}
	readAgain := testReadNoRelease(world.provider)
	if _, err := world.currentWizard().Restart(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeEvidence ||
		!strings.Contains(err.Error(), "no signed measurements") {
		t.Fatalf("an SEV-SNP machine started with no release source: %v", err)
	}
	readAgain()
	unpin()
	world.onMachine(t, first.StackId, first.MachineType)
	world.verify.provider.Profiles = []*ComputePolicyProfile{&newer}
	if _, err := world.currentWizard().Restart(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeEvidence ||
		!strings.Contains(err.Error(), "no longer pins the image") {
		t.Fatalf("an unpinned image started: %v", err)
	}
	if world.adapter.count("restart") != 0 {
		t.Fatal("an unpinned image booted")
	}
}

// A restart cut off after its evidence, its wizard built again, does not go on, since the nonce is spent: it says to
// restart again, which takes incarnation 3 and reads past the second boot's lines too. The second incarnation, admitted
// by then, is revoked before the third boots.
func TestCloudEnclaveRestartInterruptedAfterEvidenceTakesTheNextNumber(t *testing.T) {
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
	if _, err := world.currentWizard().Create(t.Context(), &CloudCreateParams{StackId: &first.StackId}); CloudErrorCode(err) != CloudCodeEvidence ||
		!strings.Contains(err.Error(), "restart it again") {
		t.Fatalf("an interrupted restart went on: %v", err)
	}
	world.enrollNext(t, "third")
	again, err := world.currentWizard().Restart(t.Context(), first.StackId)
	if err != nil || again.Pending != "admission" || again.Record.Incarnation != 3 || *again.Record.SidecarId != world.enrolled.SidecarId ||
		again.Record.Prior.SidecarId != *first.SidecarId {
		t.Fatalf("the second restart: %+v, %v", again, err)
	}
	world.logRevocation(t, posted+2, secondId)
	finished := world.admitted(t, first.StackId)
	if finished.Incarnation != 3 || finished.Prior != nil {
		t.Fatalf("the enclave after two restarts: %+v", finished)
	}
}

// The decision verdict on the request a next incarnation waits for, taken by the inbox.
func (self *testCloudEnclaveDaemonWorld) decide(t *testing.T, waiting *CloudCreateResult, verdict protocol.ApprovalVerdict) {
	t.Helper()
	request := self.approvals.pendingRequest(&ApprovalPendingError{ApprovalId: *waiting.Record.ApprovalId})
	uses := uint32(0)
	if verdict == protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE {
		uses = 1
	}
	if _, err := self.approvals.inbox.Receive(t.Context(), self.approvals.decision(request, self.approvals.spend.phone,
		protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, verdict, uses)); err != nil {
		t.Fatal(err)
	}
}

// Every request waits for a decision from now on, where the world's gate takes each as approved.
func (self *testCloudEnclaveDaemonWorld) askPerson(t *testing.T) {
	t.Helper()
	t.Cleanup(self.admit.sidecar.InstallGate(self.approvals.gate))
}

// The record the vault holds of the stack.
func (self *testCloudEnclaveDaemonWorld) stackRecord(t *testing.T, stackId Id) *CloudStackRecord {
	t.Helper()
	read, err := self.stacks.Read(t.Context(), stackId)
	if err != nil || read.Record == nil {
		t.Fatalf("the stack's record: %+v, %v", read, err)
	}
	return read.Record
}

// A request waits for the person while its machine is resized: no decision on it can start the enclave any more, so
// going on with it says to ask again, and asking again names the new machine under the next number.
func TestCloudEnclaveRestartAsksAnewOnceItsMachineChanged(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.askPerson(t)
	wizard := world.currentWizard()
	waiting, err := wizard.Restart(t.Context(), first.StackId)
	if err != nil || waiting.Pending != "approval" {
		t.Fatalf("the restart: %+v, %v", waiting, err)
	}
	if _, err := wizard.Resize(t.Context(), first.StackId, "cpu-4", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := wizard.Create(t.Context(), &CloudCreateParams{StackId: &first.StackId}); CloudErrorCode(err) != CloudCodeConflict ||
		!strings.Contains(err.Error(), "ask again") {
		t.Fatalf("a request for another machine went on: %v", err)
	}
	again, err := wizard.Restart(t.Context(), first.StackId)
	if err != nil || again.Pending != "approval" || *again.Record.ApprovalId == *waiting.Record.ApprovalId || again.Record.Incarnation != 3 ||
		again.Record.Prior.SidecarId != *first.SidecarId {
		t.Fatalf("the restart asked again: %+v, %v", again, err)
	}
	action, err := ParseStoredCanonicalAction(again.Record.EnclaveAction)
	if err != nil || action.Action.GetEnclave().GetShape() != "cpu-4" || action.Action.GetEnclave().GetIncarnation() != 3 {
		t.Fatalf("the second request: %v, %v", action, err)
	}
	if world.adapter.count("restart") != 0 {
		t.Fatal("a restart no one approved reached the VM")
	}
}

// A request the person withdraws is no approval and no obstacle: the record goes back to the incarnation that runs, and
// the next restart asks again.
func TestCloudEnclaveRestartWithdrawnLeavesTheEnclaveRunning(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.askPerson(t)
	wizard := world.currentWizard()
	waiting, err := wizard.Restart(t.Context(), first.StackId)
	if err != nil || waiting.Pending != "approval" {
		t.Fatalf("the restart: %+v, %v", waiting, err)
	}
	world.decide(t, waiting, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	approvalId := *waiting.Record.ApprovalId
	cancel, err := proto.Marshal(world.approvals.signedCancel(world.approvals.spend.phone, approvalId))
	if err != nil {
		t.Fatal(err)
	}
	func() {
		world.approvals.log.stateLock.Lock()
		defer world.approvals.log.stateLock.Unlock()
		world.approvals.log.approvalIdCancels[approvalId] = cancel
	}()
	if err := world.approvals.inbox.Poll(t.Context()); err != nil {
		t.Fatal(err)
	}
	withdrawn, err := wizard.Create(t.Context(), &CloudCreateParams{StackId: &first.StackId})
	if CloudErrorCode(err) != CloudCodeDenied || !strings.Contains(err.Error(), "withdrawn") || withdrawn == nil ||
		!cloudStackRecordsEqual(withdrawn.Record, first) {
		t.Fatalf("the withdrawn restart: %+v, %v", withdrawn, err)
	}
	if next, err := wizard.Restart(t.Context(), first.StackId); err != nil || next.Pending != "approval" || *next.Record.ApprovalId == approvalId {
		t.Fatalf("the next restart: %+v, %v", next, err)
	}
	if world.adapter.count("restart") != 0 {
		t.Fatal("a withdrawn restart reached the VM")
	}
}

// The network whose store comes to holderId's sidecar once arrived says so.
type testCloudStoreArrives struct {
	cloudWizardNetwork
	holderId Id
	arrived  func() bool
}

// The world's network, whose store comes to first's enclave as soon as its next start is on the record.
func (self *testCloudEnclaveDaemonWorld) storeArrives(t *testing.T, network cloudWizardNetwork, first *CloudStackRecord) *testCloudStoreArrives {
	return &testCloudStoreArrives{cloudWizardNetwork: network, holderId: *first.SidecarId, arrived: func() bool {
		return self.stackRecord(t, first.StackId).Prior != nil
	}}
}

// Whether the sidecar is the holder by now.
func (self *testCloudStoreArrives) cloudKeepsStore(sidecarId Id) (bool, error) {
	return sidecarId == self.holderId && self.arrived(), nil
}

// The store moves to the enclave while the person decides on its restart. The restart finds it there before anything is
// revoked or stopped, since its B opens no store, and the record goes back to the incarnation that runs.
func TestCloudEnclaveRestartFindsAStoreThatCameMeanwhile(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	first := world.finished(t, CloudKindIndexerEnclave)
	posted := len(world.posted(t))
	wizard := world.currentWizard()
	wizard.network = world.storeArrives(t, wizard.network, first)
	refused, err := wizard.Restart(t.Context(), first.StackId)
	if CloudErrorCode(err) != CloudCodeHoldsStore || refused == nil || !cloudStackRecordsEqual(refused.Record, first) {
		t.Fatalf("the restart of the store's new holder: %+v, %v", refused, err)
	}
	world.runsAs(t, first, 2)
	if len(world.posted(t)) != posted || world.adapter.count("restart")+world.adapter.count("stop") != 0 {
		t.Fatal("the store's holder was revoked or its VM stopped")
	}
}

// The person's stop ends the incarnation with its VM: revoked first, and by one revocation however often it is asked. The
// store's holder ends nothing (TestAStoppedEnclaveKeepsTheStorage).
func TestCloudEnclaveStopEndsTheIncarnation(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	first := world.finished(t, CloudKindIndexerEnclave)
	posted := len(world.posted(t))
	wizard := world.currentWizard()

	world.adapter.stateLock.Lock()
	world.adapter.failOnce["stop"] = cloudRefusal(CloudCodeRefused, "a synthetic refusal of the stop")
	world.adapter.stateLock.Unlock()
	if err := wizard.Stop(t.Context(), first.StackId); CloudErrorCode(err) != CloudCodeRefused {
		t.Fatalf("the stop the cloud refused: %v", err)
	}
	// revoked before the cloud was asked
	world.logRevocation(t, posted, *first.SidecarId)
	if err := wizard.Stop(t.Context(), first.StackId); err != nil {
		t.Fatal(err)
	}
	if state, disk := world.adapter.vmState(first.Resources); state != "stopped" || !disk || len(world.posted(t)) != posted+1 {
		t.Fatalf("the stopped VM is %q, its disk %t, after %d posts", state, disk, len(world.posted(t))-posted)
	}

	// its start is the next incarnation, which revokes nothing more
	world.enrollNext(t, "second")
	if err := wizard.start(t.Context(), first.StackId, nil); err != nil {
		t.Fatal(err)
	}
	started := world.admitted(t, first.StackId)
	if started.Incarnation != 2 || len(world.posted(t)) != posted+2 {
		t.Fatalf("the enclave after its stop and start: %+v, %d posts", started, len(world.posted(t))-posted)
	}
}

// The person gives the store up with the enclave that holds it: "delete the store too" ends its incarnation, which nothing
// else of theirs could, and once that is on the network's log deletes its VM. Without those words nothing is revoked or
// deleted.
func TestCloudEnclaveDeleteWithItsStoreEndsTheIncarnation(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	first := world.finished(t, CloudKindIndexerEnclave)
	posted := len(world.posted(t))
	wizard := world.currentWizard()
	wizard.network = &testCloudStoreKeeper{cloudWizardNetwork: wizard.network, holderId: *first.SidecarId}
	world.enclaveHasStore(first)
	if err := wizard.Delete(t.Context(), first.StackId, false); CloudErrorCode(err) != CloudCodeHoldsStore {
		t.Fatalf("the store's holder was deleted without a word on the store: %v", err)
	}
	if len(world.posted(t)) != posted || world.adapter.count("delete") != 0 {
		t.Fatal("a refused delete revoked or deleted the enclave")
	}
	// the network's log has to show the revocation before anything of the enclave's goes
	if err := wizard.Delete(t.Context(), first.StackId, true); CloudErrorCode(err) != CloudCodeConflict || len(world.adapter.stacks) != 1 {
		t.Fatalf("the delete whose revocation the log doesn't show yet: %v, %d stacks", err, len(world.adapter.stacks))
	}
	world.logRevocation(t, posted, *first.SidecarId)
	if err := wizard.Delete(t.Context(), first.StackId, true); err != nil || len(world.adapter.stacks) != 0 {
		t.Fatalf("the delete with the store: %v, %d stacks", err, len(world.adapter.stacks))
	}
}

// The network whose log this device doesn't get to read, or takes the designation's end no more, as the test says.
type testCloudClosedLog struct {
	*testCloudStoreKeeper
	isUnread  bool
	isPending bool
}

// Ends with the wait where the log's word never comes.
func (self *testCloudClosedLog) cloudAwaitEnded(ctx context.Context, ended []*bridge.AuthPin) error {
	if self.isUnread {
		<-ctx.Done()
		return ctx.Err()
	}
	return self.testCloudStoreKeeper.cloudAwaitEnded(ctx, ended)
}

// The end signed and not taken, where the test says so.
func (self *testCloudClosedLog) cloudEndIndexer(ctx context.Context, record *CloudStackRecord) error {
	if self.isPending {
		return ErrSidecarActPending
	}
	return self.testCloudStoreKeeper.cloudEndIndexer(ctx, record)
}

// The network's log on the enclave's own disk closes with its device: one press still ends the wait and what the person
// pays for. Where the disk has nothing of the storage alone, the log is elsewhere: nothing goes before it has both ends,
// and the next press goes on.
func TestCloudEnclaveDeleteEndsThoughItsLogClosed(t *testing.T) {
	moveWaits := enclaveStoreMoveWaits
	t.Cleanup(func() { enclaveStoreMoveWaits = moveWaits })
	for _, c := range []struct {
		name string
		log  testCloudClosedLog
		// the storage goes with the machine
		loses bool
	}{
		{name: "unread, with the storage", log: testCloudClosedLog{isUnread: true}, loses: true},
		{name: "unread, without the storage", log: testCloudClosedLog{isUnread: true}},
		{name: "pending, with the storage", log: testCloudClosedLog{isPending: true}, loses: true},
		{name: "pending, without the storage", log: testCloudClosedLog{isPending: true}},
	} {
		enclaveStoreMoveWaits = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error) { return !c.loses, nil }
		world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
		first := world.finished(t, CloudKindIndexerEnclave)
		posted := len(world.posted(t))
		wizard, log := world.currentWizard(), c.log
		wizard.settings.EndReadTimeout = 20 * time.Millisecond
		log.testCloudStoreKeeper = &testCloudStoreKeeper{cloudWizardNetwork: wizard.network, holderId: *first.SidecarId}
		world.enclaveHasStore(first)
		wizard.network = &log
		args := &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: first.StackId}, DeleteStore: c.loses}
		erased, err := wizard.Erase(t.Context(), args)
		if c.loses {
			if err != nil || !erased.IndexerStands || len(world.adapter.stacks) != 0 {
				t.Errorf("%s: %+v, %v, %d stacks", c.name, erased, err, len(world.adapter.stacks))
			}
			continue
		}
		if refused := CloudErrorCode(err) == CloudCodeConflict || c.log.isPending && errors.Is(err, ErrSidecarActPending); !refused || len(world.adapter.stacks) != 1 {
			t.Fatalf("%s: %v, %d stacks", c.name, err, len(world.adapter.stacks))
		}
		world.logRevocation(t, posted, *first.SidecarId)
		log.isUnread, log.isPending = false, false
		if erased, err = wizard.Erase(t.Context(), args); err != nil || erased.IndexerStands || len(world.adapter.stacks) != 0 {
			t.Errorf("%s, pressed again: %+v, %v, %d stacks", c.name, erased, err, len(world.adapter.stacks))
		}
	}
}

// A restart cut off after its admission left an incarnation admitted that the record no longer names. The delete finds it
// by the enclave and asks for its revocation, rather than leave a device admitted that has no record.
func TestCloudEnclaveDeleteFindsAnIncarnationTheRecordForgot(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	t.Cleanup(world.admit.sidecar.InstallAuthority(&testCloudEnclaveAdmissions{
		testCloudEnclaveAuthority: &testCloudEnclaveAuthority{testActAuthority: newTestActAuthority(), net: world.admit.net},
	}))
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
	world.askPerson(t)
	if again, err := world.currentWizard().Restart(t.Context(), first.StackId); err != nil || again.Pending != "approval" ||
		slices.Contains(again.Record.sidecarIds(), secondId) {
		t.Fatalf("the second restart: %+v, %v", again, err)
	}
	if err := world.currentWizard().Delete(t.Context(), first.StackId, false); CloudErrorCode(err) != CloudCodeRevokeFirst || world.adapter.count("delete") != 0 {
		t.Fatalf("the stack of an admitted incarnation was deleted: %v", err)
	}
	world.admit.net.mustPost(world.admit.device, bridge.SignedType_SIGNED_SIDECAR_REVOKE, &bridge.SidecarRevoke{
		Header: world.admit.net.header(), SidecarId: secondId.Bytes(), Reason: bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_REMOVED,
	})
	if err := world.currentWizard().Delete(t.Context(), first.StackId, false); err != nil || len(world.adapter.stacks) != 0 {
		t.Fatalf("the delete once none stands: %v, %d stacks", err, len(world.adapter.stacks))
	}
}

// The daemon's cloud.restart answers at once with the next incarnation's record and runs the steps itself, as
// cloud.create does.
func TestCloudDaemonRestartRunsInTheBackground(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.enrollNext(t, "second")
	answer := &CloudCreateResult{}
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudRestart, &DaemonCloudStackParams{StackId: first.StackId}, true, answer); rpcErr != nil {
		t.Fatalf("cloud.restart: %+v", rpcErr)
	}
	if !answer.Running || answer.Record.Incarnation != 2 || answer.Record.Step != CloudStepNone {
		t.Fatalf("cloud.restart answered %+v", answer)
	}
	world.rpc.daemon.cloudCreates.Wait()
	status, err := world.currentWizard().Status(context.Background(), first.StackId)
	if err != nil || status.Running || status.Pending != "admission" || *status.Record.SidecarId != world.enrolled.SidecarId {
		t.Fatalf("the restart in the background: %+v, %v", status, err)
	}
}

// The person's cloud.start leaves an enclave that runs alone, and starts a stopped one as its next incarnation, never on
// the boot values its VM already spent.
func TestCloudDaemonStartOfAStoppedEnclaveIsARestart(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.enrollNext(t, "second")
	stack := &DaemonCloudStackParams{StackId: first.StackId}
	call := func(method string) {
		if rpcErr := world.rpc.call(t, DaemonModeControl, method, stack, true, nil); rpcErr != nil {
			t.Fatalf("%s: %+v", method, rpcErr)
		}
		world.rpc.daemon.cloudCreates.Wait()
	}
	call(DaemonMethodCloudStart)
	if world.adapter.count("restart")+world.adapter.count("start") != 0 {
		t.Fatal("a running enclave was started")
	}
	call(DaemonMethodCloudStop)
	call(DaemonMethodCloudStart)
	status, err := world.currentWizard().Status(context.Background(), first.StackId)
	if err != nil || status.Record.Incarnation != 2 || status.Pending != "admission" || world.adapter.count("restart") != 1 || world.adapter.count("start") != 0 {
		t.Fatalf("the started enclave: %+v, %v", status, err)
	}
}

// A VM that the cloud booted again by itself runs, by the cloud's word, and serves nothing, since its invite is spent:
// the person's Start is a restart. Its console tells: the evidence of a boot after the one the enclave enrolled in. A
// console that does not read, or that holds other lines alone, leaves the running enclave as it is.
func TestCloudEnclaveStartAfterTheCloudBootedItsVm(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	world.enrollNext(t, "second")
	wizard := world.currentWizard()
	// the daemon's launch, whose steps keep the progress Status answers from, run to their end here
	launch := func(run func(context.Context)) bool {
		run(t.Context())
		return true
	}
	start := func() {
		t.Helper()
		if err := wizard.start(t.Context(), first.StackId, launch); err != nil {
			t.Fatal(err)
		}
	}
	wrote := func(lines ...[]byte) {
		world.adapter.stateLock.Lock()
		defer world.adapter.stateLock.Unlock()
		stack, _ := world.adapter.vmWithLock(first.Resources)
		stack.console = append(stack.console, bytes.Join(lines, nil)...)
	}

	wrote([]byte("[  900.000000] a line of the running kernel's\r\n"))
	start()
	world.adapter.failOnce["console"] = errors.New("no answer")
	start()
	if world.adapter.count("restart") != 0 {
		t.Fatal("a running enclave was restarted")
	}

	wrote([]byte("[    0.000000] Linux version\r\n"), world.boot(&CloudCreateArgs{StackId: first.StackId, Bootstrap: first.Bootstrap, Nonce: first.Nonce}))
	start()
	status, err := wizard.Status(t.Context(), first.StackId)
	if err != nil || status.Record.Incarnation != 2 || status.Pending != "admission" || world.adapter.count("restart") != 1 || world.adapter.count("start") != 0 {
		t.Fatalf("the enclave whose VM the cloud booted: %+v, %v", status, err)
	}
}

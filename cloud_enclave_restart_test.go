//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The restart of an own-cloud enclave (cloud_enclave_restart.go) in the create tests' world: a fake Google Cloud whose
// VM keeps its console over a restart, the synthetic TDX world's evidence for the B and nonce each boot was given, and
// the enclave net as the network's log.

package sidecar

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The stack of an enclave of kind that runs, its admission and designation in the network's log.
func (self *testCloudEnclaveDaemonWorld) finished(t *testing.T, kind string) *CloudStackRecord {
	t.Helper()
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

// The enclave that holds the network's store is not restarted, since nothing could file its next incarnation's
// admission while it is stopped; nor is a plain cloud indexer, which starts as itself, or an enclave whose create never
// finished. Nothing is written, minted or asked of the cloud.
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
	if _, err := wizard.Restart(t.Context(), stackId); CloudErrorCode(err) != CloudCodeHoldsStore {
		t.Fatalf("the store's holder restarted: %v", err)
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
// Google's start for a device with no signed release to check it by.
func TestCloudEnclaveRestartKeepsTheVmsImage(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	first := world.finished(t, CloudKindAgentsEnclave)
	own := world.verify.profile
	newer := *own
	newer.Id, newer.GuestVersion, newer.PayloadRootSha256 = own.Id+"-newer", "9.9.9", strings.Repeat("ab", 32)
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
		!strings.Contains(err.Error(), "no signed measurements") {
		t.Fatalf("an SEV-SNP machine started with no release source: %v", err)
	}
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

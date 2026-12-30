//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The way from a cloud's restart to the open storage (enclave_store_reopen_device.go), whole: the wizard of an Owner's
// device whose key the network's log holds, a fake Google Cloud, the synthetic TDX world's evidence, and a guest that opens
// a real store with the real log in it.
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

// The create tests' world whose enclave holds the network's storage, with the log on its disk.
type testReopenCloud struct {
	*testCloudEnclaveDaemonWorld
	first *CloudStackRecord
	disk  *testReopenDisk
	// what the enclave that runs now has done with its disk
	mounted *enclaveStoreDisk
	written *ConfigState
	// every ENCLAVE_STORE_OPEN, and how many answers are lost on their way
	opens [][]byte
	lost  int
	// the vault lies in the storage, and answers while that is open
	vault *testReopenVault
	// which device has the storage by our servers, whom the device tells apart from the network's log
	servers testStorageHolderApi
}

// The person's vault, silent while the storage that it lies in is closed.
type testReopenVault struct {
	MemberHarnessConfigVault
	closed bool
}

var errTestReopenVault = errors.New("the storage does not answer")

func (self *testReopenVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if self.closed {
		return nil, errTestReopenVault
	}
	return self.MemberHarnessConfigVault.History(ctx, args)
}

func (self *testReopenVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if self.closed {
		return nil, errTestReopenVault
	}
	return self.MemberHarnessConfigVault.WritePaths(ctx, args)
}

func newTestReopenCloud(t *testing.T) *testReopenCloud {
	t.Helper()
	sidecar, _, delta := newActTestSidecar(t)
	clock, identity := sidecar.clock.(*identityTestClock), sidecar.currentIdentity()
	clock.current = time.UnixMilli(testConfigStartMs).UTC()
	net := newTestEnclaveNetOn(t, newTestConfigNetOfId(t, identity.NetworkId, testConfigLogSettings(), testConfigStartMs))
	// the device's own key, by which the log on the disk takes what it signs
	letIn := net.admission(testConfigDevice{sidecarId: identity.SidecarId, memberId: net.ownerMemberId, key: testConfigDeviceKey("replaced")}, nil, false, 0, 0)
	letIn.IdentityPublicKey = bytes.Clone(identity.IdentityPublicKey)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_ADMIT, letIn)
	// what the device files goes into the log under the first device's name, which the fixture can sign for
	admit := (&testEnclaveAdmitWorld{net: net, sidecar: sidecar, delta: delta, device: net.owner}).withAdmitter(t)
	world := &testReopenCloud{
		testCloudEnclaveDaemonWorld: newTestCloudEnclaveDaemonWorldOn(t, newTestCloudEnclaveWorldOn(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER, admit)),
	}
	stacks := world.stacks.(*cloudVaultStackStore)
	open := stacks.args.Vault
	stacks.args.holder = sidecar.enclaveHolder()
	stacks.args.Vault = func(repoId Id) MemberHarnessConfigVault {
		if world.vault == nil {
			world.vault = &testReopenVault{MemberHarnessConfigVault: open(repoId)}
		}
		return world.vault
	}

	world.first = world.finished(t, CloudKindIndexerEnclave)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(testConfigDevice{sidecarId: *world.first.SidecarId}))
	// the store that this device used before its start, without which it signs no opening
	if err := sidecar.updateStorageStateRecord(func(record *StorageStateRecord) {
		record.StoreInUse = &storageStateStoreRef{Mode: StorageModeNetwork, HolderId: world.first.SidecarId}
	}); err != nil {
		t.Fatal(err)
	}
	world.servers.install(sidecar)
	world.disk = newTestReopenDisk(t, net.testConfigNet, clock, len(net.entries), nil)
	world.store = world.guest
	t.Cleanup(world.stops)
	// as a page of the clouds reads it, by which this device keeps the record
	if record := world.stackRecord(t, world.first.StackId); !cloudStackRecordsEqual(record, world.first) {
		t.Fatalf("the holder's record %+v", record)
	}
	return world
}

// The guest's two calls, on what it is itself: its own sidecar and key, and the evidence that it wrote.
func (self *testReopenCloud) guest(ctx context.Context, verified *CloudEnclaveVerified, messageType protocol.MessageType, body []byte) ([]byte, error) {
	device := self.admit.sidecar.currentIdentity()
	if self.mounted == nil {
		disk, err := self.disk.open()
		if err != nil {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: EnclaveStoreRefusalOf(err)}
		}
		self.mounted = disk
	}
	if messageType == protocol.MessageType_ENCLAVE_STORE_LOOK {
		look := &protocol.EnclaveStoreLook{}
		if err := proto.Unmarshal(body, look); err != nil {
			return nil, err
		}
		if _, err := self.mounted.admits(ctx, device.SidecarId, device.IdentityPublicKey); err != nil {
			return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_FAILED_PRECONDITION, Message: EnclaveStoreRefusalOf(err)}
		}
		result, err := self.mounted.look(ctx, look)
		if err != nil {
			return nil, err
		}
		return proto.MarshalOptions{Deterministic: true}.Marshal(result)
	}
	open, ok := parseEnclaveStoreOpen(body)
	if !ok {
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_INVALID_ARGUMENT}
	}
	genesis := bridge.GenesisChain(self.admit.net.signedGenesis)
	incarnation, err := newEnclaveStoreIncarnation(verified.Bootstrap, DefaultEnclaveFormatSettings(), genesis[:], self.enrolled.SidecarId, self.record.IdentityPublicKey, verified.EvidenceSha256)
	if err != nil {
		return nil, err
	}
	self.opens = append(self.opens, bytes.Clone(body))
	switch {
	case self.written != nil && !bytes.Equal(body, self.opens[0]):
		err = enclaveStoreRefused(EnclaveStoreRefusedDone, "another yes was used")
	case self.written == nil:
		if err = self.mounted.check(ctx, incarnation, device.SidecarId, open); err == nil {
			self.written, err = self.mounted.write(ctx, incarnation, open.GetStatements())
		}
	}
	refusal := EnclaveStoreRefusalOf(err)
	if err != nil && refusal == "" {
		return nil, err
	}
	if 0 < self.lost {
		self.lost -= 1
		return nil, &SubprotocolError{Code: protocol.ErrorCode_ERR_UNAVAILABLE}
	}
	result := &protocol.EnclaveStoreOpenResult{Refusal: refusal}
	if refusal == "" {
		result.Tip = self.written.Pin()
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(result)
}

// The enclave's process ends, and with it what it had of its disk.
func (self *testReopenCloud) stops() {
	if self.mounted != nil {
		if err := self.mounted.close(); err != nil {
			self.t.Error(err)
		}
	}
	self.mounted, self.written, self.opens = nil, nil, nil
}

// The network's log is on the enclave's own disk, whose storage is closed, or is held for a move into it: the next
// statement that the device files finds no holder that answers, and waits.
func (self *testReopenCloud) logAway() {
	self.admit.delta.answersNext("away")
}

// The cloud restarts the machine by itself: the guest writes evidence for the values it had, has nothing left to enroll
// with, and serves nothing. The storage is closed, and the vault in it. The next start enrolls as label says.
func (self *testReopenCloud) cloudRestarts(label string) {
	self.t.Helper()
	self.stops()
	record := self.stackRecord(self.t, self.first.StackId)
	console := append([]byte("[    0.000000] Linux version\r\n"), self.boot(&CloudCreateArgs{StackId: record.StackId, Bootstrap: record.Bootstrap, Nonce: record.Nonce})...)
	func() {
		self.adapter.stateLock.Lock()
		defer self.adapter.stateLock.Unlock()
		vm, ok := self.adapter.vmWithLock(record.Resources)
		if !ok {
			self.t.Fatal("no VM to restart")
		}
		vm.console, vm.state = append(vm.console, console...), "running"
	}()
	self.vault.closed = true
	self.enrollNext(self.t, label)
}

// The device reads the log on at the storage that opened, and its vault answers again.
func (self *testReopenCloud) follows() {
	self.t.Helper()
	net := self.admit.net
	page, err := self.mounted.sequencer.ReadEntries(self.t.Context(), net.networkId, net.n)
	if err != nil {
		self.t.Fatal(err)
	}
	for _, entry := range page.Entries {
		net.push(entry)
	}
	self.vault.closed = false
}

// Fails unless the storage is open on the enclave's start number and nowhere else, the disk's log having it as the holder.
func (self *testReopenCloud) requireOpen(result *CloudCreateResult, err error, number uint64) {
	self.t.Helper()
	if err != nil || result.Pending != "" || result.Record.Prior != nil || result.Record.Step != CloudStepDesignate || result.Record.incarnation() != number {
		self.t.Fatalf("the opening: %+v, %v", result, err)
	}
	if self.written == nil {
		self.t.Fatal("the disk stayed closed")
	}
	enrolledId, starts := self.enrolled.SidecarId, self.written.EnclaveIncarnations(EnclaveIdTagAtom(*self.first.EnclaveId))
	if holder, named := self.written.StoreIndexer(); !named || holder.SidecarId != enrolledId || *result.Record.SidecarId != enrolledId || !slices.Equal(starts, []Id{enrolledId}) {
		self.t.Fatalf("the disk's log names %+v, its starts %v, the record %s", holder, starts, result.Record.SidecarId)
	}
	if named := self.servers.named; named.HolderId != enrolledId || named.EnclaveId == nil || *named.EnclaveId != EnclaveIdTagAtom(*self.first.EnclaveId) {
		self.t.Fatalf("our servers have %+v as the storage's holder", named)
	}
	if state, disk := self.adapter.vmState(result.Record.Resources); state != "running" || !disk {
		self.t.Fatalf("the VM is %q, its disk %t", state, disk)
	}
}

// Fails where the device filed anything that lets a device in or names a holder since it had filed count statements: the
// network's log is on the closed disk, and nothing but the opening writes there.
func (self *testReopenCloud) requireNothingFiled(count int) {
	self.t.Helper()
	for _, signed := range self.posted(self.t)[count:] {
		switch signedType := bridge.SignedType(signed.GetType()); signedType {
		case bridge.SignedType_SIGNED_SIDECAR_ADMIT, bridge.SignedType_SIGNED_INDEXER_SET:
			self.t.Fatalf("the device filed a %s", signedType)
		}
	}
}

// A phone, which unlocks as it is picked up: the person's one yes brings the storage back after the cloud's restart, from
// the device's own copy of the record while the vault is closed. The disk's machine is neither made anew nor deleted, and
// the vault has the new start once the device reads the log on.
func TestTheStorageOpensAgainAfterItsCloudsRestart(t *testing.T) {
	world := newTestReopenCloud(t)
	wizard, holder, posted := world.currentWizard(), world.admit.sidecar.enclaveHolder(), len(world.posted(t))
	status, err := wizard.EnclaveStore(t.Context())
	if err != nil || !status.Held || !status.Opens || status.Locked || status.Silent || status.StackId == nil || *status.StackId != world.first.StackId {
		t.Fatalf("the storage in use: %+v, %v", status, err)
	}

	world.cloudRestarts("second")
	result, err := wizard.unlockStore(t.Context(), world.first.StackId, nil)
	world.requireOpen(result, err, 2)
	world.requireNothingFiled(posted)
	if world.adapter.count("restart") != 1 || world.adapter.count("create") != 1 || world.adapter.count("delete_vm")+world.adapter.count("delete")+world.adapter.count("stop") != 0 {
		t.Fatalf("the cloud was asked for %v", world.adapter.calls)
	}
	if len(world.opens) != 1 {
		t.Fatalf("%d openings", len(world.opens))
	}

	// open, and this device hasn't read that yet: a second press does nothing
	if again, err := wizard.unlockStore(t.Context(), world.first.StackId, nil); err != nil || again.Record.incarnation() != 2 || world.adapter.count("restart") != 1 {
		t.Fatalf("a second press: %+v, %v", again, err)
	}
	if _, file, err := holder.kept(); err != nil || file == nil || !file.Ahead {
		t.Fatalf("the copy after the opening: %+v, %v", file, err)
	}
	world.follows()
	if record := world.stackRecord(t, world.first.StackId); record.incarnation() != 2 || record.Prior != nil || *record.SidecarId != world.enrolled.SidecarId {
		t.Fatalf("the record after the opening: %+v", record)
	}
	if _, file, err := holder.kept(); err != nil || file == nil || file.Ahead {
		t.Fatalf("the vault did not get the start: %+v, %v", file, err)
	}
	stacks := world.stacks.(*cloudVaultStackStore)
	if read, err := stacks.readVault(t.Context(), world.first.StackId); err != nil || read.Record.incarnation() != 2 {
		t.Fatalf("the vault's record: %+v, %v", read, err)
	}

	// and again, from what the first opening left
	world.cloudRestarts("third")
	result, err = wizard.unlockStore(t.Context(), world.first.StackId, nil)
	world.requireOpen(result, err, 3)
}

// The person restarts an enclave whose storage serves: the vault answers as the start begins and closes under it, so the
// start goes by this device's copy from its first write.
func TestARestartGoesOnAsTheVaultClosesUnderIt(t *testing.T) {
	world := newTestReopenCloud(t)
	world.enrollNext(t, "second")
	boot := world.adapter.enclaveConsole
	world.adapter.enclaveConsole = func(args *CloudCreateArgs) []byte {
		world.vault.closed = true
		return boot(args)
	}
	result, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
	if err != nil || result.Record.incarnation() != 1 || world.adapter.count("restart") != 0 {
		t.Fatalf("a press while the storage serves: %+v, %v", result, err)
	}
	restarted, err := world.currentWizard().Restart(t.Context(), world.first.StackId)
	if err != nil || restarted.Pending != CloudPendingUnlock || len(world.opens) != 0 {
		t.Fatalf("a restart with nobody's yes to the opening: %+v, %v", restarted, err)
	}
	stacks := world.stacks.(*cloudVaultStackStore)
	world.vault.closed = false
	if read, err := stacks.readVault(t.Context(), world.first.StackId); err != nil || !cloudStackRecordsEqual(read.Record, world.first) {
		t.Fatalf("the vault has the start before it opened: %+v, %v", read, err)
	}
	world.vault.closed = true
	result, err = world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
	world.requireOpen(result, err, 2)
	if world.adapter.count("restart") != 1 {
		t.Fatalf("%d restarts", world.adapter.count("restart"))
	}
}

// A computer, which asks for its unlock right before it signs: the start waits at the last step with nothing signed, a
// refused unlock leaves it there, and the next press goes on without another start.
func TestTheStorageWaitsForTheComputersUnlock(t *testing.T) {
	world := newTestReopenCloud(t)
	wizard := world.currentWizard()
	world.cloudRestarts("second")
	asked, refuse := 0, false
	ctx := withDeviceUnlock(t.Context(), func(ctx context.Context, running *Sidecar, device sidecarLetIn) error {
		asked += 1
		if device.deviceId != world.enrolled.SidecarId || device.number != world.enrolled.SafetyNumber {
			t.Errorf("asked about %+v", device)
		}
		if refuse {
			return errors.New("the person closed the question")
		}
		return nil
	})
	tip := world.admit.net.log.State().Pin()
	waits, err := wizard.unlockStore(ctx, world.first.StackId, nil)
	if err != nil || waits.Pending != CloudPendingUnlock || asked != 0 || len(world.opens) != 0 {
		t.Fatalf("the start before the unlock: %+v, %v, %d questions", waits, err, asked)
	}
	if status, err := wizard.EnclaveStore(t.Context()); err != nil || !status.Locked || !status.Opens || status.Pending != CloudPendingUnlock {
		t.Fatalf("the storage while it waits: %+v, %v", status, err)
	}

	refuse = true
	if _, err := wizard.unlockStore(ctx, world.first.StackId, nil); !errors.Is(err, ErrSidecarActPresence) || asked != 1 || len(world.opens) != 0 {
		t.Fatalf("a refused unlock: %v, %d questions, %d openings", err, asked, len(world.opens))
	}
	if state, err := world.mounted.state(t.Context()); err != nil || !proto.Equal(state.Pin(), tip) {
		t.Fatalf("the disk's log went on without a yes: %v", err)
	}
	refuse = false
	result, err := wizard.unlockStore(ctx, world.first.StackId, nil)
	world.requireOpen(result, err, 2)
	if asked != 2 || world.adapter.count("restart") != 1 {
		t.Fatalf("%d questions, %d restarts", asked, world.adapter.count("restart"))
	}
}

// A machine whose evidence is refused gets nothing, and is stopped with its disk kept: that disk is the only copy.
func TestARefusedMachineLeavesTheStorageOnItsDisk(t *testing.T) {
	world := newTestReopenCloud(t)
	world.cloudRestarts("second")
	world.otherNonce = bytes.Repeat([]byte{9}, 32)
	// in the background, as every app and the daemon have it: the wizard keeps what became of it
	if _, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, func(run func(context.Context)) bool {
		run(t.Context())
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if status, err := world.currentWizard().EnclaveStore(t.Context()); err != nil || !status.Locked || status.Running ||
		status.Code != CloudCodeEvidence || !strings.Contains(status.Message, "kept") {
		t.Fatalf("a machine with another's evidence: %+v, %v", status, err)
	}
	if state, disk := world.adapter.vmState(world.first.Resources); state != "stopped" || !disk {
		t.Fatalf("the refused VM is %q, its disk %t", state, disk)
	}
	if world.mounted != nil || len(world.opens) != 0 || world.adapter.count("delete_vm")+world.adapter.count("delete")+world.adapter.count("delete_disk") != 0 {
		t.Fatalf("the refused machine was asked for its disk, or something was deleted: %v", world.adapter.calls)
	}
	// what runs next proves itself, and has the storage
	world.otherNonce = nil
	world.enrollNext(t, "third")
	result, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
	world.requireOpen(result, err, 3)
}

// The cloud attached an older disk, or somebody put one there. The device that knows better signs nothing.
func TestAnOlderDiskIsNotSignedFor(t *testing.T) {
	world := newTestReopenCloud(t)
	net := world.admit.net
	net.admitDevice(net.owner, net.device("a phone let in since", net.ownerMemberId), 0)
	world.cloudRestarts("second")
	_, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
	if CloudErrorCode(err) != EnclaveStoreRefusedOlder || len(world.opens) != 0 {
		t.Fatalf("an older disk: %v, %d openings", err, len(world.opens))
	}
	if state, err := world.mounted.state(t.Context()); err != nil || state.Pin().GetVersion() != net.n-1 {
		t.Fatalf("something was written to the older disk: %v", err)
	}
	if state, disk := world.adapter.vmState(world.first.Resources); state != "running" || !disk {
		t.Fatalf("the VM is %q, its disk %t", state, disk)
	}
}

// The answer to the opening is lost: the same call goes again and opens nothing twice. And where the device goes away with
// the answer, its next start goes on from what the disk's log has by then.
func TestAnOpeningGoesOnAfterALostAnswer(t *testing.T) {
	world := newTestReopenCloud(t)
	world.cloudRestarts("second")
	world.lost = 2
	result, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
	world.requireOpen(result, err, 2)
	if len(world.opens) != 3 || !bytes.Equal(world.opens[0], world.opens[1]) || !bytes.Equal(world.opens[0], world.opens[2]) {
		t.Fatalf("%d openings, not the same three times", len(world.opens))
	}

	world = newTestReopenCloud(t)
	world.cloudRestarts("second")
	wizard := world.currentWizard()
	gone, leave := context.WithCancel(t.Context())
	defer leave()
	guest := world.store
	world.store = func(ctx context.Context, verified *CloudEnclaveVerified, messageType protocol.MessageType, body []byte) ([]byte, error) {
		answer, err := guest(ctx, verified, messageType, body)
		if messageType == protocol.MessageType_ENCLAVE_STORE_OPEN {
			leave()
			return nil, context.Canceled
		}
		return answer, err
	}
	if _, err := wizard.unlockStore(gone, world.first.StackId, nil); err == nil || world.written == nil {
		t.Fatalf("the device went away and heard an answer: %v", err)
	}
	world.store = guest
	// the app starts again: nothing of what it verified is left, so the enclave starts once more
	world.rebuild(t)
	world.stops()
	world.enrollNext(t, "third")
	result, err = world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil)
	world.requireOpen(result, err, 3)
}

// Only the network's Owner opens it: another person's device is told so, before anything starts.
func TestOnlyAnOwnersDeviceOpensTheStorage(t *testing.T) {
	world := newTestReopenCloud(t)
	world.cloudRestarts("second")
	net := world.admit.net
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SUSPEND, &bridge.Suspend{
		Header: net.header(), Subject: world.admit.sidecar.currentIdentity().SidecarId.Bytes(), SuspendId: aclTestSuspendId("the device was lost"),
	})
	wizard := world.currentWizard()
	if _, err := wizard.unlockStore(t.Context(), world.first.StackId, nil); CloudErrorCode(err) != EnclaveStoreRefusedSigner || world.adapter.count("restart") != 0 {
		t.Fatalf("a suspended device: %v", err)
	}
	if status, err := wizard.EnclaveStore(t.Context()); err != nil || !status.Held || status.Opens {
		t.Fatalf("what a suspended device is offered: %+v, %v", status, err)
	}
}

// The person stops the enclave with the storage: nothing of it is removed from the network, whose log is on the stopped
// disk, and Start brings the storage back like the cloud's own restart.
func TestAStoppedEnclaveKeepsTheStorage(t *testing.T) {
	world := newTestReopenCloud(t)
	wizard, posted := world.currentWizard(), len(world.posted(t))
	if err := wizard.Stop(t.Context(), world.first.StackId); err != nil {
		t.Fatal(err)
	}
	if state, disk := world.adapter.vmState(world.first.Resources); state != "stopped" || !disk || len(world.posted(t)) != posted {
		t.Fatalf("the stopped VM is %q, its disk %t, after %d statements", state, disk, len(world.posted(t))-posted)
	}
	world.stops()
	world.vault.closed = true
	world.enrollNext(t, "second")
	if err := wizard.start(t.Context(), world.first.StackId, nil); err != nil {
		t.Fatal(err)
	}
	world.requireOpen(&CloudCreateResult{Record: world.stackRecord(t, world.first.StackId)}, nil, 2)
	world.requireNothingFiled(posted)
}

// The policy names a newer image: the enclave's next machine opens the same disk, on the person's yes, and the first machine
// goes once the storage is open.
func TestTheStorageMovesToTheNewestImage(t *testing.T) {
	world := newTestReopenCloud(t)
	world.releaseImage()
	world.adapter.signIn()
	world.enrollNext(t, "second")
	wizard, posted := world.currentWizard(), len(world.posted(t))
	waits, err := wizard.Update(t.Context(), world.first.StackId)
	if err != nil || waits.Pending != CloudPendingUnlock || len(world.opens) != 0 {
		t.Fatalf("the newest image with nobody's yes to the opening: %+v, %v", waits, err)
	}
	if _, disk := world.adapter.vmState(world.first.Resources); disk {
		t.Fatal("the first VM still has the disk that the next one reads")
	}
	world.vault.closed = true
	result, err := wizard.unlockStore(t.Context(), world.first.StackId, nil)
	world.requireOpen(result, err, 2)
	world.requireNothingFiled(posted)
	if state, _ := world.adapter.vmState(world.first.Resources); state != "gone" {
		t.Fatalf("the first VM is %q once the storage is open", state)
	}
}

// The network's storage goes over to the Owner's computer, which the log names from now on, and a part of it is still on
// the enclave's disk alone for as long as leaves says so.
func (self *testReopenCloud) storageLeaves(leaves *bool) {
	self.t.Helper()
	net := self.admit.net
	keeper := net.device("the Owner's computer", net.ownerMemberId)
	net.admitDevice(net.owner, keeper, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.storeIndexerSet(keeper))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, &protocol.IndexerSet{
		Header: net.header(), SidecarId: self.first.SidecarId.Bytes(), Scope: protocol.IndexerScope_INDEXER_SCOPE_NETWORK, Retire: true,
	})
	before := enclaveStoreLeaves
	self.t.Cleanup(func() { enclaveStoreLeaves = before })
	enclaveStoreLeaves = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error) {
		return *leaves && enclaveId == *self.first.EnclaveId, nil
	}
}

// The storage leaves the enclave, whose cloud restarts it before everything was fetched. The network's log is at the new
// holder, so the next start is one like any other: it is let in there, and nobody signs an opening. Until the last part is
// fetched a delete wants the words "delete the store too".
func TestAnEnclaveThatTheStorageLeavesStartsLikeAnyOther(t *testing.T) {
	world, leaves := newTestReopenCloud(t), true
	world.storageLeaves(&leaves)
	world.stops()
	world.enrollNext(t, "second")
	wizard, posted := world.currentWizard(), len(world.posted(t))
	if err := wizard.Delete(t.Context(), world.first.StackId, false); CloudErrorCode(err) != CloudCodeHoldsStore || world.adapter.count("delete") != 0 {
		t.Fatalf("a part of the storage was deleted with nobody's word on it: %v", err)
	}
	if err := wizard.restartForStore(t.Context(), world.first.StackId, nil); err != nil {
		t.Fatal(err)
	}
	world.logRevocation(t, posted, *world.first.SidecarId)
	record := world.admitted(t, world.first.StackId)
	if record.Prior != nil || record.Incarnation != 2 || *record.SidecarId != world.enrolled.SidecarId ||
		cloudBootstrapReopens(record.Bootstrap, DefaultEnclaveFormatSettings()) || len(world.opens) != 0 {
		t.Fatalf("the start of an enclave that the storage leaves: %+v, %d openings", record, len(world.opens))
	}

	leaves = false
	if err := wizard.restartForStore(t.Context(), world.first.StackId, nil); CloudErrorCode(err) != EnclaveStoreRefusedMoved {
		t.Fatalf("an enclave with nothing of the storage was started for it: %v", err)
	}
}

// Its next machine's evidence is refused: that one is let in nowhere, and stopped with its disk kept, which an enclave with
// nothing of the storage loses.
func TestARefusedMachineKeepsWhatTheStorageLeftThere(t *testing.T) {
	world, leaves := newTestReopenCloud(t), true
	world.storageLeaves(&leaves)
	world.stops()
	world.enrollNext(t, "second")
	posted := len(world.posted(t))
	world.otherNonce = bytes.Repeat([]byte{9}, 32)
	err := world.currentWizard().restartForStore(t.Context(), world.first.StackId, nil)
	if CloudErrorCode(err) != CloudCodeEvidence || !strings.Contains(err.Error(), "kept") {
		t.Fatalf("a machine with another's evidence: %v", err)
	}
	if state, disk := world.adapter.vmState(world.first.Resources); state != "stopped" || !disk || world.adapter.count("delete_vm")+world.adapter.count("delete")+world.adapter.count("delete_disk") != 0 {
		t.Fatalf("the refused VM is %q, its disk %t: %v", state, disk, world.adapter.calls)
	}
	world.requireNothingFiled(posted)
}

// The enclave that holds the storage goes by the words "delete the store too" alone. Its log is on the disk that goes, so
// the delete ends whether that log doesn't answer, or takes the removal of the enclave's device and closes with it before
// this device reads that. Where a move into it still waits, the old holder has everything, and a plain delete is enough.
func TestAClosedEnclaveIsDeletedWithItsStorageByThoseWordsAlone(t *testing.T) {
	for _, answers := range []bool{false, true} {
		world := newTestReopenCloud(t)
		wizard := world.currentWizard()
		world.cloudRestarts("second")
		if err := wizard.Delete(t.Context(), world.first.StackId, false); CloudErrorCode(err) != CloudCodeHoldsStore || world.adapter.count("delete") != 0 {
			t.Fatalf("the storage was deleted with nobody's word on it: %v", err)
		}
		if answers {
			keeper := &testCloudStoreKeeper{cloudWizardNetwork: wizard.network, holderId: *world.first.SidecarId}
			wizard.network, wizard.settings.EndReadTimeout = &testCloudClosedLog{testCloudStoreKeeper: keeper, isUnread: true}, 20*time.Millisecond
		} else {
			world.logAway()
		}
		if err := wizard.Delete(t.Context(), world.first.StackId, true); err != nil || len(world.adapter.stacks) != 0 {
			t.Fatalf("the delete with the storage, its log answering %t: %v", answers, err)
		}
	}

	world := newTestReopenCloud(t)
	wizard := world.currentWizard()
	waitsErr, goneIds := error(nil), []Id{}
	moveWaits, gone := enclaveStoreMoveWaits, enclaveStoreGone
	t.Cleanup(func() { enclaveStoreMoveWaits, enclaveStoreGone = moveWaits, gone })
	enclaveStoreMoveWaits = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) (bool, error) {
		return enclaveId == *world.first.EnclaveId, waitsErr
	}
	enclaveStoreGone = func(ctx context.Context, sidecar *Sidecar, enclaveId Id) error {
		goneIds = append(goneIds, enclaveId)
		return nil
	}
	waitsErr = errors.New("the move's record does not read")
	if err := wizard.Delete(t.Context(), world.first.StackId, false); CloudErrorCode(err) != CloudCodeHoldsStore || len(goneIds) != 0 {
		t.Fatalf("a delete where nothing says who has the storage: %v", err)
	}
	waitsErr = nil
	world.logAway()
	if err := wizard.Delete(t.Context(), world.first.StackId, false); err != nil || len(world.adapter.stacks) != 0 || !slices.Equal(goneIds, []Id{*world.first.EnclaveId}) {
		t.Fatalf("a delete while the old holder has everything: %v, told of %v", err, goneIds)
	}
}

// While a move into the enclave waits and the old holder's log still goes on, that log takes the removal of the enclave's
// device at once and lives on. So a delete ends the enclave's naming as the network's mail computer there too (DESIGN-COMPUTE
// 11.11): it waits until the removal is read, and nothing in the cloud goes before.
func TestADeleteEndsTheMailComputerInALogThatGoesOn(t *testing.T) {
	world, told := newTestReopenCloud(t), newTestReopenLost(t)
	wizard, posted := world.currentWizard(), len(world.posted(t))
	if err := wizard.Delete(t.Context(), world.first.StackId, false); CloudErrorCode(err) != CloudCodeConflict || !strings.Contains(err.Error(), "delete it again in a moment") {
		t.Fatalf("a delete before the removal is read: %v", err)
	}
	if world.adapter.count("delete") != 0 || len(world.adapter.stacks) != 1 || len(told.gone) != 0 {
		t.Fatalf("the enclave went before its naming: %v", world.adapter.calls)
	}
	world.logRevocation(t, posted, *world.first.SidecarId)
	posted = len(world.posted(t))
	if err := wizard.Delete(t.Context(), world.first.StackId, false); err != nil || len(world.adapter.stacks) != 0 || !slices.Equal(told.gone, []Id{*world.first.EnclaveId}) {
		t.Fatalf("the delete after it: %v, told of %v", err, told.gone)
	}
	signed := world.posted(t)[posted:]
	if len(signed) != 1 || bridge.SignedType(signed[0].GetType()) != bridge.SignedType_SIGNED_INDEXER_SET {
		t.Fatalf("the second delete signed %v", signed)
	}
	end := &protocol.IndexerSet{}
	postedBody(t, signed[0], end)
	if !end.GetRetire() || !bytes.Equal(end.GetEnclaveId(), world.first.EnclaveId.Bytes()) {
		t.Fatalf("the naming's end %v", end)
	}
}

// The copy that this device keeps of the holder's record goes once another computer holds the storage, and a write on
// another read than the last is refused.
func TestTheHoldersRecordIsKeptWhileItHoldsTheStorage(t *testing.T) {
	world := newTestReopenCloud(t)
	sidecar := world.admit.sidecar
	holder := sidecar.enclaveHolder()
	if record, err := holder.recordOf(t.Context(), EnclaveIdTagAtom(*world.first.EnclaveId)); err != nil || record == nil || record.StackId != world.first.StackId {
		t.Fatalf("the enclave's stack: %+v, %v", record, err)
	}
	// another process of the same device
	again := &enclaveHolderStacks{sidecar: sidecar}
	record, file, err := again.kept()
	if err != nil || file == nil || file.Ahead || !cloudStackRecordsEqual(record, world.first) {
		t.Fatalf("the copy read again: %+v, %v", file, err)
	}
	if _, err := again.keep(record, true, file.Count+1); CloudErrorCode(err) != CloudCodeConflict {
		t.Fatalf("a write on another read: %v", err)
	}

	world.storageLeaves(new(bool))
	world.stackRecord(t, world.first.StackId)
	if _, file, err := holder.kept(); err != nil || file != nil {
		t.Fatalf("the copy of a computer that holds nothing: %+v, %v", file, err)
	}
	if status, err := world.currentWizard().EnclaveStore(t.Context()); err != nil || status.Held {
		t.Fatalf("the storage on the Owner's computer: %+v, %v", status, err)
	}
	if _, err := world.currentWizard().unlockStore(t.Context(), world.first.StackId, nil); CloudErrorCode(err) != EnclaveStoreRefusedMoved {
		t.Fatalf("an enclave that holds nothing was unlocked: %v", err)
	}
}

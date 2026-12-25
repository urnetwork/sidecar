//go:build !ios_extension && !sidecar_http && !sidecar_page && !js && !ios && !android && !sdk_mobile_bind && !windows

// What an app asks before it ends the process of a create that only this process can finish, and how it names what an
// ended one left behind (QD-1669, owner decision 1260).

package sidecar

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The two reads as an app sees them: what ending now loses, on the Sidecar and on its daemon alike, and the stack's
// status through cloud.status and in the inventory.
func (self *testCloudEnclaveDaemonWorld) unfinished(t *testing.T, stackId Id) (loses bool, unfinished bool) {
	t.Helper()
	status := &CloudStackStatus{}
	if rpcErr := self.rpc.call(t, DaemonModeControl, DaemonMethodCloudStatus, &DaemonCloudStackParams{StackId: stackId}, false, status); rpcErr != nil {
		t.Fatalf("cloud.status: %+v", rpcErr)
	}
	stacks, err := self.currentWizard().Stacks(t.Context())
	if err != nil || len(stacks) != 1 || stacks[0].StackId != stackId || stacks[0].Unfinished != status.Unfinished {
		t.Fatalf("the inventory %+v, %v beside the status %+v", stacks, err, status)
	}
	calls := self.adapter.count("status")
	left := []*CloudStackStatus{}
	if rpcErr := self.rpc.call(t, DaemonModeControl, DaemonMethodCloudStacks, &DaemonCloudStacksParams{UnfinishedOnly: true}, false, &left); rpcErr != nil {
		t.Fatalf("cloud.stacks of the unfinished: %+v", rpcErr)
	}
	if (len(left) == 1) != status.Unfinished || 1 < len(left) || self.adapter.count("status") != calls {
		t.Fatalf("%d unfinished stacks named after %d calls to the cloud, beside the status %+v", len(left), self.adapter.count("status")-calls, status)
	}
	if len(left) == 1 && (left[0].StackId != stackId || left[0].Vm != nil || left[0].Record.EnclaveId == nil) {
		t.Fatalf("the unfinished stack's row: %+v", left[0])
	}
	loses = self.admit.sidecar.EndingLosesEnclave()
	if self.rpc.daemon.EndingLosesEnclave() != loses {
		t.Fatal("the daemon and its Sidecar differ on what ending now loses")
	}
	return loses, status.Unfinished
}

// The Sidecar as the wizard's network, in one that has no store of its own: this world's Sidecar holds no config state to
// read a holder from, and an unread one refuses a delete.
type testCloudStoreless struct {
	cloudWizardNetwork
}

func (self *testCloudStoreless) cloudStoreHolder() (Id, bool, error) {
	return Id{}, false, nil
}

// While a verified enclave waits to be admitted no call runs, and ending the process would still lose it. A process
// started again names it as unfinished, on the device that made it, and has nothing left to lose. Once the enclave is
// admitted with its settings neither is so.
func TestCloudEnclaveUnfinishedIsToldBeforeAndAfterTheProcessEnds(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
		if world.admit.sidecar.EndingLosesEnclave() {
			t.Fatal("something to lose before any create")
		}
		created := &CloudCreateResult{}
		if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindAgentsEnclave), true, created); rpcErr != nil {
			t.Fatal(rpcErr)
		}
		stackId := created.Record.StackId
		if err := world.currentWizard().args.Credentials.Put(&CloudCredential{StackId: stackId, Cloud: CloudGcp}); err != nil {
			t.Fatal(err)
		}
		if loses, unfinished := world.unfinished(t, stackId); created.Pending != "admission" || !loses || unfinished {
			t.Fatalf("waiting for its admission: loses %v, unfinished %v, pending %q", loses, unfinished, created.Pending)
		}
		if restarted {
			world.rebuild(t)
			if loses, unfinished := world.unfinished(t, stackId); loses || !unfinished {
				t.Fatalf("started again: loses %v, unfinished %v", loses, unfinished)
			}
			// what is left is deleted by the delete that exists, once this device knows who holds the network's store
			world.currentWizard().network = &testCloudStoreless{cloudWizardNetwork: world.admit.sidecar}
			if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudDelete, &DaemonCloudDeleteParams{StackId: stackId}, true, nil); rpcErr != nil {
				t.Fatalf("cloud.delete of the unfinished enclave: %+v", rpcErr)
			}
			if world.adapter.count("delete") != 1 {
				t.Fatal("the unfinished enclave's stack was not deleted")
			}
			continue
		}
		world.logAdmission(t, world.posted(t)[0])
		if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, &DaemonCloudCreateParams{CloudCreateParams: CloudCreateParams{StackId: &stackId}}, true, nil); rpcErr != nil {
			t.Fatal(rpcErr)
		}
		if loses, unfinished := world.unfinished(t, stackId); loses || unfinished {
			t.Fatalf("admitted with its settings: loses %v, unfinished %v", loses, unfinished)
		}
	}
}

// An enclave another device made is that device's to finish, so it is not named here, and one before its evidence can
// go on later.
func TestCloudEnclaveUnfinishedIsThisDevicesPastItsEvidence(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	wizard := world.currentWizard()
	selfId := world.admit.sidecar.currentIdentity().SidecarId
	for _, c := range []struct {
		kind    string
		step    string
		creator Id
		want    bool
	}{
		{kind: CloudKindIndexerEnclave, step: CloudStepEvidence, creator: selfId, want: true},
		{kind: CloudKindIndexerEnclave, step: CloudStepEvidence, creator: testConfigId("another device"), want: false},
		{kind: CloudKindIndexerEnclave, step: CloudStepEnroll, creator: selfId, want: false},
		{kind: CloudKindIndexerEnclave, step: CloudStepAdmit, creator: selfId, want: false},
		{kind: CloudKindIndexer, step: CloudStepEvidence, creator: selfId, want: false},
	} {
		record := &CloudStackRecord{StackId: NewId(), Kind: c.kind, Step: c.step, CreatorSidecarId: c.creator}
		if got := wizard.enclaveUnfinished(record); got != c.want {
			t.Errorf("%s at %s by this device %v: unfinished %v", c.kind, c.step, c.creator == selfId, got)
		}
	}
}

// An unfinished enclave keeps an idle auto-spawned daemon up for as long as it stands, and holds a restart for an
// update off for UnfinishedEnclaveHold and no longer.
func TestDaemonStaysForAnUnfinishedEnclave(t *testing.T) {
	started, clock, running, _ := startIdleTestDaemon(t, true)
	hold := DefaultSidecarSettings().LocalSettings.UnfinishedEnclaveHold
	if hold != 24*time.Hour {
		t.Fatalf("the hold is %s", hold)
	}
	stackId := NewId()
	running.unfinishedEnclaves.add(stackId, clock.Now())
	clock.Advance(time.Hour)
	if started.daemon.ShouldIdleExit() || started.daemon.Quiet(time.Minute) {
		t.Fatal("the daemon leaves an enclave only it can finish")
	}
	clock.Advance(hold)
	if started.daemon.ShouldIdleExit() || !started.daemon.Quiet(time.Minute) {
		t.Fatal("a day later the daemon idles out, or still refuses the update")
	}
	running.unfinishedEnclaves.remove(stackId)
	if !started.daemon.ShouldIdleExit() {
		t.Fatal("the daemon stays with nothing to lose")
	}
}

// A stack store in which some records do not read.
type testCloudUnreadStore struct {
	CloudStackStore
	unread map[Id]bool
}

func (self *testCloudUnreadStore) Read(ctx context.Context, stackId Id) (*CloudStackRead, error) {
	if self.unread[stackId] {
		return nil, ErrCloudStackUnreadable
	}
	return self.CloudStackStore.Read(ctx, stackId)
}

// A record that does not read hides no unfinished enclave beside it.
func TestCloudUnfinishedStacksPassOverARecordThatDoesNotRead(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	created := &CloudCreateResult{}
	if rpcErr := world.rpc.call(t, DaemonModeControl, DaemonMethodCloudCreate, testCloudEnclaveCreateParams(CloudKindIndexerEnclave), true, created); rpcErr != nil {
		t.Fatal(rpcErr)
	}
	unread := map[Id]bool{NewId(): true, NewId(): true}
	world.stacks = &testCloudUnreadStore{CloudStackStore: world.stacks, unread: unread}
	world.rebuild(t)
	credentials := world.currentWizard().args.Credentials
	for stackId := range unread {
		if err := credentials.Put(&CloudCredential{StackId: stackId, Cloud: CloudGcp}); err != nil {
			t.Fatal(err)
		}
	}
	if err := credentials.Put(&CloudCredential{StackId: created.Record.StackId, Cloud: CloudGcp}); err != nil {
		t.Fatal(err)
	}
	left, err := world.currentWizard().UnfinishedStacks(t.Context())
	if err != nil || len(left) != 1 || left[0].StackId != created.Record.StackId {
		t.Fatalf("the unfinished stacks beside two that do not read: %+v, %v", left, err)
	}
}

//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Ends the designation that the test set, or answers the error it was given once.
func (self *testCloudNetwork) cloudEndIndexer(ctx context.Context, record *CloudStackRecord) error {
	if err := self.fail("end_indexer"); err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.indexers[*record.EnclaveId] {
		delete(self.indexers, *record.EnclaveId)
		self.ended = append(self.ended, *record.EnclaveId)
	}
	return nil
}

// See cloudWizardNetwork: what the test's network ends, it has read.
func (self *testCloudNetwork) cloudAwaitEnded(ctx context.Context, ended []*bridge.AuthPin) error {
	return self.fail("await_ended")
}

// A cloud whose delete has its two halves.
type testCloudErasingAdapter struct {
	*testCloudClaimAdapter
	left []CloudStackPart
}

func (self *testCloudErasingAdapter) ErasePaid(ctx context.Context, stack *CloudStackResources) error {
	return self.call("erase_paid")
}

func (self *testCloudErasingAdapter) EraseRest(ctx context.Context, stack *CloudStackResources, devices []CloudStackDevice) ([]CloudStackPart, error) {
	if err := self.call("erase_rest"); err != nil {
		return nil, err
	}
	delete(self.servers, stack.StackId)
	return self.left, nil
}

// Has record name an indexer enclave, with the B and the nonce that its VM was made with.
func testCloudIndexerEnclave(record *CloudStackRecord, enclaveId Id) {
	record.Kind, record.EnclaveId = CloudKindIndexerEnclave, &enclaveId
	record.Bootstrap, record.Nonce = []byte("a synthetic B"), bytes.Repeat([]byte{0x07}, 32)
}

// A world with this device's own indexer enclave, its record, and the network naming it as its mail computer.
func newTestCloudEraseWorld(t *testing.T) (*testCloudClaimWorld, *testCloudErasingAdapter, Id, Id) {
	t.Helper()
	world := newTestCloudClaimWorld(t)
	adapter := &testCloudErasingAdapter{testCloudClaimAdapter: world.cloud}
	world.rebuild(t, adapter)
	stackId, enclaveId := testConfigId("the phone's stack"), testConfigId("the phone's enclave")
	world.write(t, stackId, world.store.phone, func(record *CloudStackRecord) {
		testCloudIndexerEnclave(record, enclaveId)
	})
	world.network.indexers = map[Id]bool{enclaveId: true}
	return world, adapter, stackId, enclaveId
}

// The network names no deleted mail computer, whichever way its machine went: else nobody could set up another one.
func TestCloudDeleteEndsTheIndexersDesignation(t *testing.T) {
	accessRemoved := cloudRefusal(CloudCodeAccessRemoved, "removed in the console")
	for _, c := range []struct {
		name string
		args CloudDeleteArgs
		fail map[string]error
		// what the cloud was asked
		calls []string
		// parts that may still cost money are told
		tells bool
	}{
		{name: "deleted from the app", calls: []string{"erase_paid", "erase_rest"}},
		{name: "the account is out of reach", args: CloudDeleteArgs{Removed: true}, fail: map[string]error{"erase_paid": accessRemoved}, calls: []string{"erase_paid"}, tells: true},
		{name: "deleted at the cloud itself", args: CloudDeleteArgs{Removed: true}, calls: []string{"erase_paid", "erase_rest"}},
	} {
		world, adapter, stackId, enclaveId := newTestCloudEraseWorld(t)
		for name, err := range c.fail {
			adapter.failOnce[name] = err
		}
		args := c.args
		args.StackId = stackId
		erased, err := world.wizard.Erase(t.Context(), &args)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !slices.Equal(world.network.ended, []Id{enclaveId}) || world.record(t, stackId) != nil || erased.IndexerStands {
			t.Errorf("%s: ended %v, answered %+v", c.name, world.network.ended, erased)
		}
		asked := slices.DeleteFunc(slices.Clone(adapter.calls), func(call string) bool { return call != "erase_paid" && call != "erase_rest" })
		if !slices.Equal(asked, c.calls) || (len(erased.Left) != 0) != c.tells {
			t.Errorf("%s: asked %v, left %+v", c.name, asked, erased.Left)
		}
	}
}

// The way over a removed device's machine: deleted by what the cloud shows of it, or only taken off the list.
func TestCloudClaimedDeleteEndsTheIndexersDesignation(t *testing.T) {
	for _, way := range []string{"deleted", "forgotten"} {
		world, _, _, _ := newTestCloudEraseWorld(t)
		enclaveId := testConfigId("the laptop's enclave")
		world.network.indexers = map[Id]bool{enclaveId: true}
		world.write(t, world.stackId, world.store.laptop, func(record *CloudStackRecord) {
			testCloudIndexerEnclave(record, enclaveId)
		})
		var err error
		if way == "deleted" {
			facts := world.shown(t)
			err = world.wizard.DeleteConfirmed(t.Context(), &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: world.stackId}, FactsSha256: facts.Sha256, DeleteStore: true})
		} else {
			err = world.wizard.Forget(t.Context(), world.stackId)
		}
		if err != nil || !slices.Equal(world.network.ended, []Id{enclaveId}) {
			t.Errorf("%s: %v, ended %v", way, err, world.network.ended)
		}
	}
}

// Without the person's key nothing goes, neither here nor in the cloud, and the delete can be run again. A person who may
// not end the designation still ends what they pay for, and is told.
func TestCloudDeleteWithoutTheIndexersEnd(t *testing.T) {
	world, adapter, stackId, enclaveId := newTestCloudEraseWorld(t)
	world.network.failOnce["end_indexer"] = ErrSidecarActPresence
	if _, err := world.wizard.Erase(t.Context(), &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: stackId}}); !errors.Is(err, ErrSidecarActPresence) {
		t.Fatalf("without the key: %v", err)
	}
	if adapter.count("erase_paid") != 0 || world.record(t, stackId) == nil || !world.network.indexers[enclaveId] {
		t.Fatal("something went without the person's key")
	}
	world.network.failOnce["end_indexer"] = ErrSidecarGateDenied
	erased, err := world.wizard.Erase(t.Context(), &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: stackId}})
	if err != nil || !erased.IndexerStands || world.record(t, stackId) != nil {
		t.Fatalf("by a member: %+v, %v", erased, err)
	}
}

// A delete whose free half fails is told as such: nothing costs money, the machine is gone, and the next run goes on with
// the rest and not with the machine.
func TestCloudDeleteGoesOnWithTheRest(t *testing.T) {
	world, adapter, stackId, _ := newTestCloudEraseWorld(t)
	adapter.failOnce["erase_rest"] = cloudRefusal(CloudCodeSignIn, "sign in for the rest")
	args := &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: stackId}}
	if _, err := world.wizard.Erase(t.Context(), args); CloudErrorCode(err) != CloudCodeSignIn {
		t.Fatalf("the first run: %v", err)
	}
	status, err := world.wizard.Status(t.Context(), stackId)
	if err != nil || !status.Emptied || status.Vm == nil || status.Vm.State != "gone" || adapter.count("status") != 0 {
		t.Fatalf("between the runs: %+v, %v", status, err)
	}
	for _, part := range status.Parts {
		if part.Costs != (part.State == CloudPartGone) {
			t.Errorf("between the runs: %+v", part)
		}
	}
	adapter.left = []CloudStackPart{{Kind: CloudPartAccess, State: CloudPartThere}}
	erased, err := world.wizard.Erase(t.Context(), args)
	if err != nil || len(erased.Left) != 1 || adapter.count("erase_paid") != 1 || adapter.count("erase_rest") != 2 || world.record(t, stackId) != nil {
		t.Fatalf("the second run: %+v, %v", erased, err)
	}
}

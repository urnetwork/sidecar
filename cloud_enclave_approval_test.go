//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The test phone approves kind 19 over the same request, spend and ledger
// implementation the device uses. All keys and provider answers are local.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Run the synthetic phone's consent only if the first call waited for it.
type testCloudApprovalGate struct {
	world *testApprovalWorld
}

// Re-enter the gate once the exact signed decision reaches its inbox.
func (self *testCloudApprovalGate) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error {
	world := self.world
	err := world.gate.Authorize(ctx, action, decision)
	pending := &ApprovalPendingError{}
	if !errors.As(err, &pending) {
		return err
	}
	request := world.pendingRequest(err)
	if _, err := world.inbox.Receive(ctx, world.approve(request)); err != nil {
		return err
	}
	return world.gate.Authorize(ctx, action, nil)
}

// The live table changed between the card and the next provision attempt.
type testCloudPriceChange struct {
	*testCloudAdapter
}

// Preserve every plan field except the VM price.
func (self testCloudPriceChange) Plan(ctx context.Context, ask *CloudPlanArgs) (*CloudPlan, error) {
	plan, err := self.testCloudAdapter.Plan(ctx, ask)
	if err == nil {
		plan.Price.VmNanoUsdPerHour += 1
	}
	return plan, err
}

// The adapter's plans while the price cannot be read.
type testCloudNoPrice struct {
	*testCloudAdapter
}

// The plan with no price.
func (self testCloudNoPrice) Plan(ctx context.Context, ask *CloudPlanArgs) (*CloudPlan, error) {
	plan, err := self.testCloudAdapter.Plan(ctx, ask)
	if err == nil {
		plan.Price = nil
	}
	return plan, err
}

// The wizard stops before minting an invite, resumes the exact bytes on
// its own device and never spends the authorization on a changed region.
func TestCloudRegionGateAndResume(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_INDEXER)
	device := world.admit.sidecar
	approvals := world.approvals
	t.Cleanup(device.InstallGate(approvals.gate))
	ctx := t.Context()
	started, err := world.currentWizard().Create(ctx, &testCloudEnclaveCreateParams(CloudKindIndexerEnclave).CloudCreateParams)
	if err != nil || started.Pending != "approval" || started.Record.ApprovalId == nil || started.Record.Step != CloudStepNone ||
		world.adapter.count("create") != 0 || world.minter.count() != 0 {
		t.Fatalf("preapproval: %+v, %v", started, err)
	}
	stack := started.Record
	id := *stack.ApprovalId
	request := approvals.pendingRequest(&ApprovalPendingError{ApprovalId: id})
	if !bytes.Equal(stack.EnclaveAction, request.Action.Bytes) || request.Action.Action.GetEnclave().GetRegion() != "us-central1" ||
		request.Action.Action.GetEnclave().GetPricePerHour() != 71_000_000 {
		t.Fatal("card differs from the stack")
	}
	if _, err := approvals.inbox.Receive(ctx, approvals.approve(request)); err != nil {
		t.Fatal(err)
	}
	world.rebuild(t)
	wizard := world.currentWizard()
	// The caller's reply and the store do not share action bytes.
	read, err := world.stacks.Read(ctx, stack.StackId)
	if err != nil {
		t.Fatal(err)
	}
	other := cloneCloudStackRecord(read.Record)
	other.Region = "europe-west4"
	if _, err := wizard.runCreate(ctx, &CloudStackRead{Record: other}); err == nil || world.adapter.count("create") != 0 || world.minter.count() != 0 {
		t.Fatal("the approval moved to a different region")
	}
	other = cloneCloudStackRecord(read.Record)
	other.EnclaveAction = nil
	other.Step = CloudStepInvite
	if _, err := wizard.runCreate(ctx, &CloudStackRead{Record: other}); err == nil || world.minter.count() != 0 {
		t.Fatal("an old unsigned stack resumed")
	}
	wizard.args.Adapters[CloudGcp] = testCloudPriceChange{testCloudAdapter: world.adapter}
	// a request at the price as it is now takes the old one's place, and the old decision carries nothing to it
	asked, err := wizard.Create(ctx, &CloudCreateParams{StackId: &stack.StackId})
	if err != nil || asked.Pending != "approval" || asked.Record.ApprovalId == nil || *asked.Record.ApprovalId == id || world.minter.count() != 0 {
		t.Fatalf("the approval survived a higher VM price: %+v, %v", asked, err)
	}
	stack, id = asked.Record, *asked.Record.ApprovalId
	request = approvals.pendingRequest(&ApprovalPendingError{ApprovalId: id})
	if request.Action.Action.GetEnclave().GetPricePerHour() != 71_000_001 || !bytes.Equal(stack.EnclaveAction, request.Action.Bytes) {
		t.Fatalf("the new request's price %d", request.Action.Action.GetEnclave().GetPricePerHour())
	}
	if _, err := approvals.inbox.Receive(ctx, approvals.approve(request)); err != nil {
		t.Fatal(err)
	}
	resumed, err := wizard.Create(ctx, &CloudCreateParams{StackId: &stack.StackId})
	if err != nil || resumed.Pending != "admission" || !bytes.Equal(resumed.Record.EnclaveAction, stack.EnclaveAction) ||
		world.adapter.count("create") != 1 || world.minter.count() != 1 {
		t.Fatalf("resume: %+v, %v", resumed, err)
	}
	key := ApprovalEffectKey(id, request.Action.ActionId(id))
	if found, err := device.cloudCreateLookup(ctx, stack.EnclaveAction, key[:]); err != nil || found.State != ApprovalOutcomeDone {
		t.Fatalf("receipt: %+v, %v", found, err)
	}
	other = cloneCloudStackRecord(stack)
	other.EnclaveAction[0] ^= 1
	if _, err := device.cloudCreateLookup(ctx, other.EnclaveAction, key[:]); err == nil {
		t.Fatal("a receipt authorized other bytes")
	}
	if err := device.currentCoreSecrets().Delete(cloudInstructionName(key[:])); err != nil {
		t.Fatal(err)
	}
	if _, err := wizard.Create(ctx, &CloudCreateParams{StackId: &stack.StackId}); err == nil || world.adapter.count("create") != 1 {
		t.Fatal("resumed without the local receipt")
	}
}

// A local standing grant cannot create a receipt. Disclosure grace or a
// missing decision cannot cause even the first invite to be minted.
func TestCloudRegionRequiresPersonalReview(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	wizard := world.currentWizard()
	wizard.enclaveDisclosure = func(ctx context.Context, id string) (*ComputeDisclosureVerdict, error) {
		return &ComputeDisclosureVerdict{Id: id, Asks: true, Scope: ComputeDisclosureScopePerson, Version: 2, Acknowledged: 1, Covered: true, InGrace: true}, nil
	}
	ctx := t.Context()
	if _, err := wizard.Create(ctx, &testCloudEnclaveCreateParams(CloudKindAgentsEnclave).CloudCreateParams); !errors.Is(err, ErrDisclosureRequired) ||
		world.minter.count() != 0 || world.adapter.count("create") != 0 {
		t.Fatalf("grace incorrectly admitted: %v", err)
	}
	instruction := &cloudCreateInstruction{device: world.admit.sidecar, canonical: testApprovalCloudAction(t, EnclaveProviderGcp, "us-central1", 1).Bytes}
	if _, err := instruction.Run(ctx, nil); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatalf("a grant issued an instruction: %v", err)
	}
}

// A price absent from the provider's table is distinct from a bad entry.
func TestCloudRegionEstimate(t *testing.T) {
	if value, err := cloudEnclaveEstimate(nil); err != nil || value != 0 {
		t.Fatalf("unknown: %d %v", value, err)
	}
	for _, price := range []*CloudPrice{
		{Source: CloudPriceSourceTable, VmNanoUsdPerHour: math.MaxInt64, DiskNanoUsdPerHour: 1},
		{Source: CloudPriceSourceCatalog, VmNanoUsdPerHour: -1},
		{Source: CloudPriceSourceCatalog},
		{Source: "other", VmNanoUsdPerHour: 1},
	} {
		if _, err := cloudEnclaveEstimate(price); err == nil {
			t.Fatalf("accepted a malformed estimate: %+v", price)
		}
	}
}

// The card names the enclave as the person did, and the decision covers no other name.
func TestCloudEnclaveApprovalNamesTheEnclave(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	t.Cleanup(world.admit.sidecar.InstallGate(world.approvals.gate))
	params := testCloudEnclaveCreateParams(CloudKindAgentsEnclave).CloudCreateParams
	params.Name = "builder"
	started, err := world.currentWizard().Create(t.Context(), &params)
	if err != nil || started.Pending != "approval" || started.Record.ApprovalId == nil {
		t.Fatalf("preapproval: %+v, %v", started, err)
	}
	request := world.approvals.pendingRequest(&ApprovalPendingError{ApprovalId: *started.Record.ApprovalId})
	detail, err := world.admit.sidecar.OpenActionDetail5(request.Action)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("builder, stack %s (%s, %d GiB)", started.Record.StackId, started.Record.MachineType, started.Record.DataDiskGiB); detail.GetName() != want {
		t.Fatalf("the card names %q, want %q", detail.GetName(), want)
	}
	if _, err := world.approvals.inbox.Receive(t.Context(), world.approvals.approve(request)); err != nil {
		t.Fatal(err)
	}
	renamed := cloneCloudStackRecord(started.Record)
	renamed.Name = "other"
	if _, err := world.currentWizard().runCreate(t.Context(), &CloudStackRead{Record: renamed}); !errors.Is(err, ErrSidecarGateDenied) || world.minter.count() != 0 {
		t.Fatalf("the approval moved to another name: %v", err)
	}
}

// A request filed while the machine's price could not be read is not the one a decision stands on once it can: the person
// is asked again with the price. What was approved at a price stands while Google's catalog cannot be read, and waits.
func TestCloudEnclaveApprovalAsksAgainAtAPrice(t *testing.T) {
	world := newTestCloudEnclaveDaemonWorld(t, protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS)
	t.Cleanup(world.admit.sidecar.InstallGate(world.approvals.gate))
	wizard := world.currentWizard()
	approve := func(result *CloudCreateResult, err error, price uint64) {
		t.Helper()
		if err != nil || result.Pending != "approval" || result.Record.ApprovalId == nil {
			t.Fatalf("the request at %d: %+v, %v", price, result, err)
		}
		request := world.approvals.pendingRequest(&ApprovalPendingError{ApprovalId: *result.Record.ApprovalId})
		if request.Action.Action.GetEnclave().GetPricePerHour() != price {
			t.Fatalf("the request's price is %d, want %d", request.Action.Action.GetEnclave().GetPricePerHour(), price)
		}
		if _, err := world.approvals.inbox.Receive(t.Context(), world.approvals.approve(request)); err != nil {
			t.Fatal(err)
		}
	}
	wizard.args.Adapters[CloudGcp] = testCloudNoPrice{testCloudAdapter: world.adapter}
	started, err := wizard.Create(t.Context(), &testCloudEnclaveCreateParams(CloudKindAgentsEnclave).CloudCreateParams)
	approve(started, err, 0)
	resume := &CloudCreateParams{StackId: &started.Record.StackId}
	wizard.args.Adapters[CloudGcp] = world.adapter
	asked, err := wizard.Create(t.Context(), resume)
	approve(asked, err, 71_000_000)
	if world.minter.count() != 0 || world.adapter.count("create") != 0 {
		t.Fatal("an approval that showed no price made a machine at one")
	}
	wizard.args.Adapters[CloudGcp] = testCloudNoPrice{testCloudAdapter: world.adapter}
	if held, err := wizard.Create(t.Context(), resume); CloudErrorCode(err) != CloudCodeSignIn || held == nil ||
		!bytes.Equal(held.Record.EnclaveAction, asked.Record.EnclaveAction) || world.minter.count() != 0 {
		t.Fatalf("with the price unread: %+v, %v", held, err)
	}
	wizard.args.Adapters[CloudGcp] = world.adapter
	if made, err := wizard.Create(t.Context(), resume); err != nil || made.Pending != "admission" || !bytes.Equal(made.Record.EnclaveAction, asked.Record.EnclaveAction) {
		t.Fatalf("with the price read again: %+v, %v", made, err)
	}
}

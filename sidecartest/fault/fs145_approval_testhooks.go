//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// Each cloud stack opens a separate kind 19 request, including a stack whose guest is later refused.

package fault

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The fixture phone and requesting laptop share the Net clock with the wizard.
func fs145InstallApproval(net *Net, world *fs145World) error {
	approvals, err := sidecartest.NewApprovalWorld(net, "fs145-approval")
	if err != nil {
		return err
	}
	remove, err := sidecar.InstallCloudApprovalGateForTest(world.world.Host.Sidecar.Sidecar(), approvals.Gate())
	if err != nil {
		return err
	}
	world.approvals = approvals
	world.removeGate = remove
	context.AfterFunc(net.Context(), remove)
	return nil
}

// A pending create keeps its exact request without issuing an invite or starting the guest.
func fs145Waiting(world *fs145World, stackId sidecar.Id, result *sidecar.CloudCreateResult) bool {
	stored := world.world.Stacks().Record(stackId)
	record := result.Record
	return result.Pending == "approval" && !result.Running && record != nil && record.StackId == stackId &&
		record.Step == sidecar.CloudStepNone && record.ApprovalId != nil && record.EnclaveId != nil &&
		record.InviteCount == 0 && record.Resources == nil && stored != nil && stored.Step == sidecar.CloudStepNone &&
		stored.InviteCount == 0 && stored.Resources == nil && stored.ApprovalId != nil && *stored.ApprovalId == *record.ApprovalId &&
		stored.EnclaveId != nil && *stored.EnclaveId == *record.EnclaveId && bytes.Equal(stored.EnclaveAction, record.EnclaveAction)
}

// First refuse a decision by the requester itself, then resume the same stack after the phone's one use.
func fs145ApproveCreate(ctx context.Context, world *fs145World, params *sidecar.DaemonCloudCreateParams, name string) (sidecar.Id, error) {
	before := len(world.world.Invites())
	first := &sidecar.CloudCreateResult{}
	if err := world.world.Call(sidecar.DaemonMethodCloudCreate, params, first); err != nil {
		return sidecar.Id{}, err
	}
	plan := params.Plan
	if err := world.name(name, plan.Cloud); err != nil {
		return sidecar.Id{}, err
	}
	stackId, err := world.stack(name)
	if err != nil {
		return sidecar.Id{}, err
	}
	if !fs145Waiting(world, stackId, first) || first.Record.Cloud != plan.Cloud || first.Record.Kind != plan.Kind ||
		first.Record.Region != plan.Region || first.Record.Shape != plan.Shape || first.Record.CreatorSidecarId != world.world.Host.Device.SidecarId {
		return sidecar.Id{}, fmt.Errorf("%s did not wait for its own approval", name)
	}
	approvalId := *first.Record.ApprovalId
	approvals := world.approvals
	request := approvals.Log().Request(approvalId)
	if request == nil || request.Request == nil || request.Action == nil || !bytes.Equal(first.Record.EnclaveAction, request.Action.Bytes) ||
		request.Action.Action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) {
		return sidecar.Id{}, fmt.Errorf("%s has no matching create request", name)
	}
	fields := request.Action.Action.GetEnclave()
	if fields.GetRegion() != plan.Region || fields.GetProvider() != plan.Cloud || fields.GetShape() != plan.Shape ||
		!bytes.Equal(fields.GetEnclaveId(), first.Record.EnclaveId.Bytes()) {
		return sidecar.Id{}, fmt.Errorf("%s requested a different enclave", name)
	}
	until := time.UnixMilli(request.Request.GetNotAfterMillis())
	own, err := approvals.SignDecision(approvalId, 1, until, approvals.Laptop, approvals.State().Pin())
	if err != nil {
		return sidecar.Id{}, err
	}
	var refusal *sidecar.SpendRefusal
	if _, err := approvals.Gate().Inbox().Receive(ctx, own); !errors.As(err, &refusal) || refusal.Code != sidecar.SpendRefusalSigner {
		return sidecar.Id{}, fmt.Errorf("%s needed a signer refusal, got %v", name, err)
	}
	resume := &sidecar.DaemonCloudCreateParams{CloudCreateParams: sidecar.CloudCreateParams{StackId: &stackId}}
	again := &sidecar.CloudCreateResult{}
	if err := world.world.Call(sidecar.DaemonMethodCloudCreate, resume, again); err != nil {
		return sidecar.Id{}, err
	}
	if !fs145Waiting(world, stackId, again) || *again.Record.ApprovalId != approvalId ||
		!bytes.Equal(again.Record.EnclaveAction, request.Action.Bytes) || len(world.world.Invites()) != before {
		return sidecar.Id{}, fmt.Errorf("%s advanced or changed the pending request", name)
	}
	if err := approvals.Approve(ctx, approvalId, 1, until, nil); err != nil {
		return sidecar.Id{}, err
	}
	return stackId, nil
}

// The restart of name's enclave waits for a kind 19 request of its own, which names the next incarnation of the same
// enclave, while the one that runs is left alone, and one the person stopped stays down and revoked. The requester cannot decide it; the phone does.
func fs145ApproveRestart(ctx context.Context, world *fs145World, name string, status *sidecar.CloudStackStatus) error {
	return fs145DecideRestart(ctx, world, name, status, true)
}

// The phone's yes, or its no, to name's restart or image update, once its request is what it should be
// (fs145ApproveRestart).
func fs145DecideRestart(ctx context.Context, world *fs145World, name string, status *sidecar.CloudStackStatus, approve bool) error {
	record := status.Record
	if status.Pending != "approval" || record == nil || record.Prior == nil || record.Step != sidecar.CloudStepNone ||
		record.SidecarId != nil || record.InviteCount != 0 || record.ApprovalId == nil || record.EnclaveId == nil || record.Resources == nil {
		return fmt.Errorf("%s's restart does not wait for its approval: %+v, %+v", name, status, record)
	}
	stopped := world.wasStopped(record.StackId)
	if vm := world.world.EnclaveVm(record.StackId); vm == nil || vm.Ended != stopped || vm.SidecarId != record.Prior.SidecarId || world.world.Admitted(vm.SidecarId) == stopped {
		return fmt.Errorf("%s was touched before its restart was approved: %+v", name, vm)
	}
	approvals := world.approvals
	request := approvals.Log().Request(*record.ApprovalId)
	if request == nil || request.Request == nil || request.Action == nil || !bytes.Equal(record.EnclaveAction, request.Action.Bytes) ||
		request.Action.Action.GetKind() != uint32(sidecar.SidecarActionEnclaveCreate) {
		return fmt.Errorf("%s has no matching restart request", name)
	}
	fields := request.Action.Action.GetEnclave()
	if !bytes.Equal(fields.GetEnclaveId(), record.EnclaveId.Bytes()) || fields.GetIncarnation() != record.Incarnation ||
		record.Incarnation != max(record.Prior.Incarnation, 1)+1 {
		return fmt.Errorf("%s requested incarnation %d in place of %d", name, fields.GetIncarnation(), record.Prior.Incarnation)
	}
	until := time.UnixMilli(request.Request.GetNotAfterMillis())
	own, err := approvals.SignDecision(*record.ApprovalId, 1, until, approvals.Laptop, approvals.State().Pin())
	if err != nil {
		return err
	}
	var refusal *sidecar.SpendRefusal
	if _, err := approvals.Gate().Inbox().Receive(ctx, own); !errors.As(err, &refusal) || refusal.Code != sidecar.SpendRefusalSigner {
		return fmt.Errorf("%s's restart needed a signer refusal, got %v", name, err)
	}
	if !approve {
		return approvals.Deny(ctx, *record.ApprovalId)
	}
	return approvals.Approve(ctx, *record.ApprovalId, 1, until, nil)
}

//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// An app's create and progress reads (QD-1858, QD-2013). The vault keeps the last completed step. The wizard
// keeps only whether a run is still working or why it stopped. On a restart a confirmed resume reads the vault
// again. Device inventory comes solely from the credentials in this network's keychain (QD-1859), and beside it stand the
// servers whose only record a removed device wrote.

package sidecar

import (
	"cmp"
	"context"
	"errors"
	"time"
)

// A stack or VM that could not be read, or a step that failed without a cloud refusal.
const CloudCodeUnavailable = "CLOUD_UNAVAILABLE"

// Progress beyond the persisted step. A direct caller expects its next resume to wait for the result.
type cloudCreateProgress struct {
	running bool
	direct  bool
	pending string
	// the console page that waits for the person
	signInId Id
	code     string
	message  string
}

// Keeps no entry after a successful completion or a delete.
func (self *CloudWizard) setCreateProgress(stackId Id, progress cloudCreateProgress) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if progress == (cloudCreateProgress{}) {
		delete(self.creates, stackId)
	} else {
		self.creates[stackId] = progress
	}
}

// The progress and, for a confirmed resume only, the console page still waiting for the person.
func (self *CloudWizard) createProgress(stackId Id) (cloudCreateProgress, *CloudSignInStart) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	progress := self.creates[stackId]
	return progress, self.signIns[progress.signInId]
}

// The wizard's public refusal, without any transport error that may name a project or a credential.
func cloudProgressError(err error) (string, string) {
	var refusal *CloudError
	if errors.As(err, &refusal) {
		return refusal.Code, refusal.Error()
	}
	if required := (*DisclosureRequiredError)(nil); errors.As(err, &required) {
		return ComputeDisclosureCodeRequired, required.Error()
	}
	if refused := (*ComputeModelRefusedError)(nil); errors.As(err, &refused) && refused.Rule == ComputeModelRuleTier {
		return CloudCodeTierOff, refused.Reason
	}
	return CloudCodeUnavailable, "the cloud operation did not complete"
}

// Starts a local create that belongs to ctx for its lifetime. The app polls Status for the step.
func (self *CloudWizard) BeginCreate(ctx context.Context, params *CloudCreateParams) (*CloudCreateResult, error) {
	return self.create(ctx, params, func(run func(context.Context)) bool {
		go run(ctx)
		return true
	})
}

// A new stack's durable id precedes the first step. Only the setup of the run belongs to the request. A caller
// that gave neither an id nor a background runner still waits for its result as Create always has.
func (self *CloudWizard) create(ctx context.Context, params *CloudCreateParams, launch func(run func(context.Context)) bool) (*CloudCreateResult, error) {
	select {
	case self.createGate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	handedOff := false
	defer func() {
		if !handedOff {
			<-self.createGate
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if params.StackId == nil {
		if full := (*EnclaveDeviceLimitError)(nil); errors.As(self.args.Sidecar.deviceRoom(ctx, 1), &full) {
			return nil, cloudRefusal(CloudCodeDeviceLimit, full.Error())
		}
	}
	read, err := self.prepareCreate(ctx, params)
	if err != nil {
		return nil, err
	}
	stackId := read.Record.StackId
	progress, signIn := self.createProgress(stackId)
	if launch == nil || (params.NewStackId == nil && (params.StackId == nil || progress.direct)) {
		result, err := self.runCreate(ctx, read)
		if err != nil {
			self.dropConfirmed(stackId)
		}
		stopped := cloudCreateProgress{direct: launch != nil && (err != nil || result != nil && result.Pending != "")}
		if err == nil && result != nil && result.SignIn != nil {
			stopped.signInId = result.SignIn.SignInId
		}
		self.setCreateProgress(stackId, stopped)
		return result, err
	}
	if read.Record.Step == CloudStepDesignate {
		return &CloudCreateResult{Record: read.Record}, nil
	}
	if signIn != nil && self.args.Now().Before(time.UnixMilli(signIn.ExpiresMs)) {
		return &CloudCreateResult{Record: read.Record, Pending: CloudPendingSignIn, SignIn: signIn}, nil
	}
	initial := cloneCloudStackRecord(read.Record)
	self.setCreateProgress(stackId, cloudCreateProgress{running: true})
	handedOff = launch(func(owner context.Context) {
		defer func() { <-self.createGate }()
		result, err := self.runCreate(owner, read)
		if err != nil {
			self.dropConfirmed(stackId)
		}
		stopped := cloudCreateProgress{}
		if err != nil {
			stopped.code, stopped.message = cloudProgressError(err)
		} else {
			stopped.pending = result.Pending
			if result.SignIn != nil {
				stopped.signInId = result.SignIn.SignInId
			}
		}
		self.setCreateProgress(stackId, stopped)
	})
	if !handedOff {
		self.setCreateProgress(stackId, cloudCreateProgress{})
		return nil, context.Canceled
	}
	return &CloudCreateResult{Record: initial, Running: true}, nil
}

// The record's state without the VM's, and what the vault holds of the stack, where the read did not fail. Read the
// running mark first so a step finishing during the read may cause one more poll, never a resume on an older record.
func (self *CloudWizard) recordStatus(ctx context.Context, stackId Id) (*CloudStackStatus, *CloudStackRead, error) {
	progress, signIn := self.createProgress(stackId)
	status := &CloudStackStatus{
		StackId: stackId, Running: progress.running, Pending: progress.pending,
		Code: progress.code, Message: progress.message,
	}
	// read on both sides of the record, whose step may move meanwhile
	held := self.enclaveRun(stackId) != nil
	read, err := self.args.Stacks.Read(ctx, stackId)
	if err != nil {
		return status, nil, err
	}
	if read.Record == nil {
		// deleted from another device: nothing of it is left to finish here
		self.dropEnclaveRun(stackId)
		return status, read, nil
	}
	status.Record, status.Left = read.Record, cloudStackLeft(read.Record)
	if cloudEnclaveKind(read.Record.Kind) && self.args.Sidecar != nil {
		status.Tier, status.TierOff = self.args.Sidecar.enclaveTiers(ctx).of(read.Record.Cloud, cloudEnclaveLabel(read.Record.Cloud, read.Record.MachineType))
	}
	status.Unfinished = !held && !status.Running && self.enclaveUnfinished(read.Record)
	if status.Unfinished {
		self.dropEnclaveRun(stackId)
	}
	status.Unfinished = status.Unfinished || self.cutOff(read.Record, progress, signIn)
	if status.Unfinished && status.Code == "" {
		status.Message = cloudCutOffText(cmp.Or(read.Record.Resources, read.Record.Planned))
	}
	if read.Record.Planned != nil && !status.Unfinished {
		// it is being made
		status.Left = nil
	}
	return status, read, nil
}

// Whether record is a making that was cut off: it names nothing made, no run here is at it or waits for the person, and
// no other device can still be. What it left may cost money, so the stack is told of until it is deleted.
func (self *CloudWizard) cutOff(record *CloudStackRecord, progress cloudCreateProgress, signIn *CloudSignInStart) bool {
	now := self.args.Now()
	waits := progress.pending != "" && progress.pending != CloudPendingSignIn || signIn != nil && now.Before(time.UnixMilli(signIn.ExpiresMs))
	if record.Resources != nil || progress.running || waits || self.isMaking(record) {
		return false
	}
	if selfId, err := self.network.cloudWizardSidecarId(); err == nil && record.CreatorSidecarId == selfId {
		return true
	}
	return record.InviteExpiresMs != 0 && !now.Before(time.UnixMilli(record.InviteExpiresMs))
}

// The record and VM state. A console's one-use page stays off every read reply.
func (self *CloudWizard) stackStatus(ctx context.Context, stackId Id, listing bool) (*CloudStackStatus, error) {
	status, read, err := self.recordStatus(ctx, stackId)
	if err != nil {
		return status, err
	}
	if read.Record == nil && read.Claim != nil {
		return self.claimStatus(stackId, read.Claim), nil
	}
	if read.Record == nil {
		if listing {
			return &CloudStackStatus{StackId: stackId, Deleted: true}, nil
		}
		return nil, cloudRefusal(CloudCodeUnknownStack, "no such stack")
	}
	if !listing && (status.Running || status.Code != "") {
		return status, nil
	}
	adapter, _, err := self.adapter(status.Record.Cloud)
	if err != nil {
		return status, err
	}
	if status.Record.Resources != nil {
		status.Vm, err = adapter.Status(ctx, status.Record.Resources)
		if CloudErrorCode(err) == CloudCodeAccessRemoved && status.Record.Resources.Names[CloudNameLeft] == CloudLeftNothing {
			// the device's access was to the VM and disk, which its own refusal deleted
			status.Vm, err = &CloudVmStatus{State: "gone"}, nil
		}
		if err == nil && status.Code == "" && !status.Running && status.Record.Resources.Names[CloudNameLeft] != "" {
			// the refusal outlives the process that ran the create, on each of the person's devices
			status.Code, status.Message = cloudProgressError(cloudEnclaveRefused(status.Record))
		}
	}
	return status, err
}

// The credential inventory, including a deleted record and a failed VM read under their own ids, and after it the
// member's other stacks (cloud_claim.go): those whose making is under way here or was cut off on any of their devices, and
// those that only a device names which counts no longer.
func (self *CloudWizard) Stacks(ctx context.Context) ([]*CloudStackStatus, error) {
	ids, err := self.args.Credentials.StackIds()
	if err != nil {
		return nil, err
	}
	statuses := make([]*CloudStackStatus, 0, len(ids))
	for _, stackId := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		status, err := self.stackStatus(ctx, stackId, true)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			status.Code, status.Message = cloudProgressError(err)
		}
		statuses = append(statuses, status)
	}
	others, err := self.otherStatuses(ctx, ids)
	if err != nil {
		return nil, err
	}
	return append(statuses, others...), nil
}

// The stacks that were not finished (CloudStackStatus.Unfinished), from the vault's records alone: no cloud is called
// and no sign-in is needed, so an app's first page can ask each time it opens. Their rows carry no Vm. A record that does
// not read is left out and hides no other; Stacks shows it with its error.
func (self *CloudWizard) UnfinishedStacks(ctx context.Context) ([]*CloudStackStatus, error) {
	ids, err := self.args.Credentials.StackIds()
	if err != nil {
		return nil, err
	}
	statuses := []*CloudStackStatus{}
	for _, stackId := range ids {
		status, _, err := self.recordStatus(ctx, stackId)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err == nil && status.Unfinished {
			statuses = append(statuses, status)
		}
	}
	others, err := self.otherStatuses(ctx, ids)
	if err != nil && len(statuses) == 0 {
		return nil, err
	}
	for _, status := range others {
		if status.Unfinished {
			statuses = append(statuses, status)
		}
	}
	return statuses, nil
}

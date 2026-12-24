//go:build !ios_extension && !sidecar_http && !sidecar_page && !js

// An app's create and progress reads (QD-1858, QD-2013). The vault keeps the last completed step. The wizard
// keeps only whether a run is still working or why it stopped. On a restart a confirmed resume reads the vault
// again. Device inventory comes solely from the credentials in this network's keychain (QD-1859).

package sidecar

import (
	"context"
	"errors"
	"time"
)

// A stack or VM that could not be read, or a step that failed without a cloud refusal.
const CloudCodeUnavailable = "CLOUD_UNAVAILABLE"

// Progress beyond the persisted step. A direct caller expects its next resume to wait for the result.
type cloudCreateProgress struct {
	running  bool
	direct   bool
	pending  string
	signInId Id
	code     string
	message  string
}

// Takes stackId for the create that holds the gate, until setCreateProgress says that it runs no more or releaseCreate:
// refused while the stack is being deleted.
func (self *CloudWizard) claimCreate(stackId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.deletes[stackId] {
		return cloudRefusal(CloudCodeConflict, "the stack is being deleted")
	}
	self.creating = &stackId
	return nil
}

// Ends the claim of the create that holds the gate.
func (self *CloudWizard) releaseCreate() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.creating = nil
}

// Takes stackId for a delete until the answered end is called: refused while a create, restart or image update of it
// runs, which would go on to make what the delete looked for and did not find, and while another delete does.
func (self *CloudWizard) claimDelete(stackId Id) (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.creating != nil && *self.creating == stackId:
		return nil, cloudRefusal(CloudCodeConflict, "the stack is being made or started: delete it once that has stopped")
	case self.deletes[stackId]:
		return nil, cloudRefusal(CloudCodeConflict, "the stack is being deleted")
	}
	self.deletes[stackId] = true
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.deletes, stackId)
	}, nil
}

// Keeps no entry after a successful completion or a delete. A create's run ends with the entry that says so, or a
// delete asked for on that word would still be refused.
func (self *CloudWizard) setCreateProgress(stackId Id, progress cloudCreateProgress) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !progress.running && self.creating != nil && *self.creating == stackId {
		self.creating = nil
	}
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
	return CloudCodeUnavailable, "the cloud operation did not complete"
}

// Starts a local create that belongs to ctx for its lifetime. The app polls Status for the step.
func (self *CloudWizard) BeginCreate(ctx context.Context, params *CloudCreateParams) (*CloudCreateResult, error) {
	return self.labeled(self.create(ctx, params, func(run func(context.Context)) bool {
		go run(ctx)
		return true
	}))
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
			self.releaseCreate()
			<-self.createGate
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// before the record is read, so no delete takes it away meanwhile; a stack with no id yet is no one's to delete
	if params != nil && params.StackId != nil {
		if err := self.claimCreate(*params.StackId); err != nil {
			return nil, err
		}
	}
	read, err := self.prepareCreate(ctx, params)
	if err != nil {
		return nil, err
	}
	stackId := read.Record.StackId
	if err := self.claimCreate(stackId); err != nil {
		return nil, err
	}
	progress, signIn := self.createProgress(stackId)
	if launch == nil || (params.NewStackId == nil && (params.StackId == nil || progress.direct)) {
		result, err := self.runCreate(ctx, read)
		if launch != nil && (err != nil || (result != nil && result.Pending != "")) {
			self.setCreateProgress(stackId, cloudCreateProgress{direct: true})
		} else {
			self.setCreateProgress(stackId, cloudCreateProgress{})
		}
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

// The record and VM state. Read the running mark first so a step finishing during the read may cause one more
// poll, never a resume on an older record. A console's one-use page stays off every read reply.
func (self *CloudWizard) stackStatus(ctx context.Context, stackId Id, listing bool) (*CloudStackStatus, error) {
	progress, _ := self.createProgress(stackId)
	status := &CloudStackStatus{
		StackId: stackId, Running: progress.running, Pending: progress.pending,
		Code: progress.code, Message: progress.message,
	}
	read, err := self.args.Stacks.Read(ctx, stackId)
	if err != nil {
		return status, err
	}
	if read.Record == nil {
		if listing {
			return &CloudStackStatus{StackId: stackId, Deleted: true}, nil
		}
		return nil, cloudRefusal(CloudCodeUnknownStack, "no such stack")
	}
	status.Record = read.Record
	status.Label, status.Holder = self.verifiedLabel(read.Record)
	// a refused restart or image update leaves the enclave it was to replace running, so its VM is read beside the refusal
	left := status.Code != "" && read.Record.Step == CloudStepDesignate
	adapter, _, err := self.adapter(read.Record.Cloud)
	status.Update = err == nil && !status.Running && self.updateOffered(read.Record, adapter)
	if !listing && (status.Running || (status.Code != "" && !left)) {
		return status, nil
	}
	if err != nil {
		return status, err
	}
	if read.Record.Resources != nil {
		status.Vm, err = adapter.Status(ctx, read.Record.Resources)
	}
	if left && ctx.Err() == nil {
		// the refusal is what the person is to read, whatever the cloud answers now
		return status, nil
	}
	return status, err
}

// The credential inventory, including a deleted record and a failed VM read under their own ids.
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
	return statuses, nil
}

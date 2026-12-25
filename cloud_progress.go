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

// What the person asks of a stack that stands, in the words a refusal uses: what to do again later, and what is being done.
type cloudStackAct struct {
	verb  string
	doing string
}

// The acts that hold a stack (claimAct).
var (
	cloudStackActDelete = cloudStackAct{verb: "delete", doing: "deleted"}
	cloudStackActStart  = cloudStackAct{verb: "start", doing: "started"}
	cloudStackActStop   = cloudStackAct{verb: "stop", doing: "stopped"}
	cloudStackActResize = cloudStackAct{verb: "resize", doing: "resized"}
)

// The refusal of whatever is asked of stackId while an act holds it, nil where none does.
func (self *CloudWizard) actConflictWithLock(stackId Id) error {
	if act, ok := self.acts[stackId]; ok {
		return cloudRefusal(CloudCodeConflict, "the stack is being "+act.doing)
	}
	return nil
}

// Takes stackId for the create that holds the gate, until setCreateProgress says that it runs no more or releaseCreate:
// refused while an act holds the stack.
func (self *CloudWizard) claimCreate(stackId Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.actConflictWithLock(stackId); err != nil {
		return err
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

// Takes stackId for act until the answered end is called: refused while a create, restart or image update of it runs, and
// while another act holds it. A create goes on to make what a delete looked for and did not find, boots the VM a stop
// ended or a resize is changing, and writes the record a resize writes. One that only waits for the person holds nothing.
func (self *CloudWizard) claimAct(stackId Id, act cloudStackAct) (func(), error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.creating != nil && *self.creating == stackId || self.creates[stackId].running {
		return nil, cloudRefusal(CloudCodeConflict, "the stack is being made or started: "+act.verb+" it once that has ended")
	}
	if err := self.actConflictWithLock(stackId); err != nil {
		return nil, err
	}
	self.acts[stackId] = act
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.acts, stackId)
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
	if launch != nil && params != nil {
		if result, behind, err := self.createBehind(ctx, params, launch); behind {
			return result, err
		}
	}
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

// Marks stackId's create as running, unless it is, and answers its progress before: refused while an act holds the
// stack, as claimCreate, for a create that does not hold the gate yet.
func (self *CloudWizard) beginCreate(stackId Id) (cloudCreateProgress, bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if err := self.actConflictWithLock(stackId); err != nil {
		return cloudCreateProgress{}, false, err
	}
	progress := self.creates[stackId]
	if progress.running {
		return progress, false, nil
	}
	self.creates[stackId] = cloudCreateProgress{running: true}
	return progress, true, nil
}

// A create the caller leaves to launch, of a stack it names. It answers from the stack's record at once and its steps
// wait for their turn in the background: a VM's first boot takes minutes, and a caller held for the turn of another
// stack's create gives up on the device long before (SCOPE-5: the app told the person that no daemon answers). behind is
// false for a call that waits for its own result, and for a restart or an update of a stack whose create still runs.
func (self *CloudWizard) createBehind(ctx context.Context, params *CloudCreateParams, launch func(run func(context.Context)) bool) (result *CloudCreateResult, behind bool, err error) {
	named := params.NewStackId
	if named == nil {
		named = params.StackId
	}
	if named == nil {
		return nil, false, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, true, err
	}
	stackId := *named
	before, claimed, err := self.beginCreate(stackId)
	if err != nil {
		return nil, true, err
	}
	if !claimed {
		if params.restart || params.update || params.NewStackId != nil {
			return nil, false, nil
		}
		read, err := self.args.Stacks.Read(ctx, stackId)
		if err != nil {
			return nil, true, err
		}
		if read.Record == nil {
			return nil, true, cloudRefusal(CloudCodeUnknownStack, "no such stack")
		}
		return &CloudCreateResult{Record: read.Record, Running: true}, true, nil
	}
	launched := false
	defer func() {
		if !launched {
			self.setCreateProgress(stackId, before)
		}
	}()
	if params.NewStackId == nil && before.direct {
		return nil, false, nil
	}
	read, err := self.prepareCreate(ctx, params)
	if err != nil {
		return nil, true, err
	}
	if read.Record.Step == CloudStepDesignate {
		return &CloudCreateResult{Record: read.Record}, true, nil
	}
	signIn := func() *CloudSignInStart {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.signIns[before.signInId]
	}()
	if signIn != nil && self.args.Now().Before(time.UnixMilli(signIn.ExpiresMs)) {
		return &CloudCreateResult{Record: read.Record, Pending: CloudPendingSignIn, SignIn: signIn}, true, nil
	}
	initial := cloneCloudStackRecord(read.Record)
	launched = launch(func(owner context.Context) {
		result, err := self.runCreateInTurn(owner, read)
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
	if !launched {
		return nil, true, context.Canceled
	}
	return &CloudCreateResult{Record: initial, Running: true}, true, nil
}

// runCreate once no other create runs. A record that waited is read again, for another device may have deleted the stack.
func (self *CloudWizard) runCreateInTurn(ctx context.Context, read *CloudStackRead) (*CloudCreateResult, error) {
	select {
	case self.createGate <- struct{}{}:
	default:
		select {
		case self.createGate <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		again, err := self.args.Stacks.Read(ctx, read.Record.StackId)
		if err == nil && again.Record == nil {
			err = cloudRefusal(CloudCodeUnknownStack, "no such stack")
		}
		if err != nil {
			<-self.createGate
			return nil, err
		}
		read = again
	}
	defer func() { <-self.createGate }()
	return self.runCreate(ctx, read)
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

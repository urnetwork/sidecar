//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// FS-145's app schedules (fs145_app.go) with the daemon's own client in the app's place, following a create as the apps'
// SDK does: one confirmed call to start it, a read of its status while it runs, and another call once it waits.

package fault

import (
	"context"
	"errors"
	"os"
	"regexp"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// How often the client looks at a create it follows.
const fs145ClientPoll = 50 * time.Millisecond

// The steps a create goes through, in order.
var fs145ClientSteps = []string{
	sidecar.CloudStepNone, sidecar.CloudStepInvite, sidecar.CloudStepCreate, sidecar.CloudStepBoot, sidecar.CloudStepEnroll,
	sidecar.CloudStepEvidence, sidecar.CloudStepAdmit, sidecar.CloudStepDesignate,
}

// A cloud refusal's code in the daemon's words.
var fs145ClientCodePattern = regexp.MustCompile(`CLOUD_[A-Z_]+`)

// A control client of the device's daemon as an Fs145App.
type fs145Client struct {
	ctx        context.Context
	cancel     context.CancelFunc
	socketPath string
	following  sync.WaitGroup

	stateLock sync.Mutex
	plans     map[sidecar.Id]sidecar.CloudPlanArgs
}

func newFs145Client(t *testing.T) *fs145Client {
	ctx, cancel := context.WithCancel(t.Context())
	self := &fs145Client{ctx: ctx, cancel: cancel, plans: map[sidecar.Id]sidecar.CloudPlanArgs{}}
	t.Cleanup(self.Close)
	return self
}

// One call on a session of its own, its refusal as the app shows it.
func (self *fs145Client) call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	hello := &sidecar.DaemonHello{Mode: sidecar.DaemonModeControl, Version: sidecar.Version, Pid: int64(os.Getpid())}
	client, err := sidecar.DialDaemon(ctx, self.socketPath, hello)
	if err != nil {
		return err
	}
	defer client.Close()
	err = client.Call(ctx, method, params, confirmed, result)
	var refusal *sidecar.DaemonRpcError
	if errors.As(err, &refusal) {
		return &Fs145AppError{Code: fs145ClientCodePattern.FindString(refusal.Message), Message: refusal.Message}
	}
	return err
}

// See Fs145App.
func (self *fs145Client) Open(socketPath string) error {
	self.socketPath = socketPath
	return nil
}

// See Fs145App.
func (self *fs145Client) Plan(ctx context.Context, args *sidecar.CloudPlanArgs) (*Fs145AppPlan, error) {
	plan := &sidecar.CloudPlan{}
	if err := self.call(ctx, sidecar.DaemonMethodCloudPlan, &sidecar.DaemonCloudPlanParams{CloudPlanArgs: *args}, false, plan); err != nil {
		return nil, err
	}
	planId := sidecar.NewId()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.plans[planId] = *args
	return &Fs145AppPlan{
		PlanId: planId, MachineType: plan.MachineType, Confidential: sidecar.CloudEnclaveMachine(args.Cloud, plan.MachineType),
		Label: string(plan.Label), Holder: plan.Holder, Disclosure: plan.Disclosure,
	}, nil
}

// See Fs145App.
func (self *fs145Client) Create(ctx context.Context, plan *Fs145AppPlan) (<-chan *Fs145AppResource, error) {
	self.stateLock.Lock()
	args, ok := self.plans[plan.PlanId]
	delete(self.plans, plan.PlanId)
	self.stateLock.Unlock()
	if !ok {
		return nil, errors.New("no such plan")
	}
	stackId := sidecar.NewId()
	return self.follow(stackId, &sidecar.CloudCreateParams{NewStackId: &stackId, Plan: args}), nil
}

// See Fs145App.
func (self *fs145Client) Resume(ctx context.Context, stackId sidecar.Id) (<-chan *Fs145AppResource, error) {
	return self.follow(stackId, &sidecar.CloudCreateParams{StackId: &stackId}), nil
}

// See Fs145App.
func (self *fs145Client) Update(ctx context.Context, stackId sidecar.Id) (<-chan *Fs145AppResource, error) {
	params := &sidecar.DaemonCloudStackParams{StackId: stackId}
	if err := self.call(ctx, sidecar.DaemonMethodCloudUpdate, params, true, &sidecar.CloudCreateResult{}); err != nil {
		return nil, err
	}
	return self.follow(stackId, nil), nil
}

// Runs request, where there is one, and then follows the stack to its end, telling each step once.
func (self *fs145Client) follow(stackId sidecar.Id, request *sidecar.CloudCreateParams) <-chan *Fs145AppResource {
	told := make(chan *Fs145AppResource, len(fs145ClientSteps)+1)
	self.following.Add(1)
	go func() {
		defer self.following.Done()
		defer close(told)
		last := ""
		for self.ctx.Err() == nil {
			if request != nil {
				params := &sidecar.DaemonCloudCreateParams{CloudCreateParams: *request}
				if err := self.call(self.ctx, sidecar.DaemonMethodCloudCreate, params, true, &sidecar.CloudCreateResult{}); err != nil {
					told <- fs145ClientFailed(stackId, last, err)
					return
				}
				request = nil
			}
			status := &sidecar.CloudStackStatus{}
			if err := self.call(self.ctx, sidecar.DaemonMethodCloudStatus, &sidecar.DaemonCloudStackParams{StackId: stackId}, false, status); err != nil {
				told <- fs145ClientFailed(stackId, last, err)
				return
			}
			resource := fs145ClientResource(status)
			if resource.State != fs145AppCreating {
				told <- resource
				return
			}
			if resource.Step != last {
				last = resource.Step
				told <- resource
			}
			if !status.Running && status.Pending != "" {
				request = &sidecar.CloudCreateParams{StackId: &stackId}
			}
			select {
			case <-self.ctx.Done():
			case <-time.After(fs145ClientPoll):
			}
		}
	}()
	return told
}

// A refused call as the machine's card.
func fs145ClientFailed(stackId sidecar.Id, step string, err error) *Fs145AppResource {
	return &Fs145AppResource{StackId: stackId, State: fs145AppFailed, Step: step, Code: fs145ClientCodePattern.FindString(err.Error()), Message: err.Error()}
}

// The status as the machine's card.
func fs145ClientResource(status *sidecar.CloudStackStatus) *Fs145AppResource {
	resource := &Fs145AppResource{StackId: status.StackId, State: fs145AppRunning, Label: string(status.Label), Holder: status.Holder, UpdateOffered: status.Update}
	if done := slices.Index(fs145ClientSteps, status.Record.Step); done < len(fs145ClientSteps)-1 {
		resource.State, resource.Step = fs145AppCreating, fs145ClientSteps[done+1]
	} else if status.Vm != nil {
		resource.State = status.Vm.State
	}
	if status.Code != "" {
		resource.Code, resource.Message = status.Code, status.Message
		if resource.State == fs145AppCreating || status.Vm == nil {
			resource.State = fs145AppFailed
		}
	}
	return resource
}

// See Fs145App.
func (self *fs145Client) Resource(ctx context.Context, stackId sidecar.Id) (*Fs145AppResource, error) {
	status := &sidecar.CloudStackStatus{}
	if err := self.call(ctx, sidecar.DaemonMethodCloudStatus, &sidecar.DaemonCloudStackParams{StackId: stackId}, false, status); err != nil {
		return nil, err
	}
	return fs145ClientResource(status), nil
}

// See Fs145App.
func (self *fs145Client) Stop(ctx context.Context, stackId sidecar.Id) error {
	return self.call(ctx, sidecar.DaemonMethodCloudStop, &sidecar.DaemonCloudStackParams{StackId: stackId}, true, nil)
}

// See Fs145App.
func (self *fs145Client) Delete(ctx context.Context, stackId sidecar.Id, deleteStore bool) error {
	return self.call(ctx, sidecar.DaemonMethodCloudDelete, &sidecar.DaemonCloudDeleteParams{StackId: stackId, DeleteStore: deleteStore}, true, nil)
}

// See Fs145App.
func (self *fs145Client) Close() {
	self.cancel()
	self.following.Wait()
}

func TestFs145AppLabels(t *testing.T) {
	fsCloudRun(t, "ENC-6 labels", func(net *Net) *Schedule { return Fs145AppLabels(net, newFs145Client(t), true) })
}

func TestFs145AppRefusals(t *testing.T) {
	fsCloudRun(t, "ENC-6 refusals", func(net *Net) *Schedule { return Fs145AppRefusals(net, newFs145Client(t), true) })
}

func TestFs145AppUpdate(t *testing.T) {
	fsCloudRun(t, "ENC-6 image update", func(net *Net) *Schedule { return Fs145AppUpdate(net, newFs145Client(t), true) })
}

func TestFs145AppStore(t *testing.T) {
	fsCloudRun(t, "ENC-6 store", func(net *Net) *Schedule { return Fs145AppStore(net, newFs145Client(t), true) })
}

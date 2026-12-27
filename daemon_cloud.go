//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The cloud wizard's control methods (STORAGE-814 T65; D-SDK-38's engine half; FS-143, FS-144): what ur and a
// remote-mode app call on the daemon to plan, create and manage a stack in the person's own cloud (cloud_wizard.go).
// cloud.clouds, cloud.plan, cloud.stacks, cloud.status and cloud.facts read. cloud.sign_in runs a desktop app's sign-in here
// (daemon_cloud_sign_in.go). cloud.sign_in_begin, cloud.projects (the places the sign-in lets the stack go, QD-1857) and
// cloud.sign_in_end are its steps for an app that takes the cloud's answer itself. All four are the person's, from
// control, and refused to an agent's session, a container and a harness's processes;
// cloud.create, cloud.restart, cloud.update, cloud.start, cloud.stop, cloud.resize, cloud.delete, cloud.forget and
// cloud.share are Confirm methods, the person's acts. cloud.regions and cloud.enclave_offers compare prices when the person
// asks (daemon_cloud_offers.go). Every one is refused outside a control session: no MCP tool or hook reaches a cloud, and
// ur native-host relays
// none (its allow-list names no cloud method). A refusal is the rpc's error, its text the CloudError's code and reason.

package sidecar

import (
	"context"
	"errors"
)

// The methods' names.
const (
	DaemonMethodCloudClouds      = "cloud.clouds"
	DaemonMethodCloudPlan        = "cloud.plan"
	DaemonMethodCloudStatus      = "cloud.status"
	DaemonMethodCloudStacks      = "cloud.stacks"
	DaemonMethodCloudSignInBegin = "cloud.sign_in_begin"
	DaemonMethodCloudSignInEnd   = "cloud.sign_in_end"
	DaemonMethodCloudProjects    = "cloud.projects"
	DaemonMethodCloudCreate      = "cloud.create"
	DaemonMethodCloudRestart     = "cloud.restart"
	DaemonMethodCloudUpdate      = "cloud.update"
	DaemonMethodCloudStart       = "cloud.start"
	DaemonMethodCloudStop        = "cloud.stop"
	DaemonMethodCloudResize      = "cloud.resize"
	DaemonMethodCloudDelete      = "cloud.delete"
	DaemonMethodCloudFacts       = "cloud.facts"
	DaemonMethodCloudForget      = "cloud.forget"
	DaemonMethodCloudShare       = "cloud.share"
)

// A cloud method called outside a control session.
var ErrDaemonCloudControlOnly = errors.New("the cloud wizard runs only from a control session: ur or an app")

// What the methods run on: the wizard of a network's Sidecar.
type DaemonCloudBackends struct {
	// The network's wizard; an error refuses the call.
	Wizard func(sidecar *Sidecar) (*CloudWizard, error)
	// The two price comparisons (daemon_cloud_offers.go). Nil takes the wizard's.
	Comparisons func(sidecar *Sidecar) (DaemonCloudComparisons, error)
	// Whether the call's process runs under a harness, true where it cannot be named. Nil asks the call's own network.
	UnderHarness func(ctx context.Context, call *DaemonCall) bool
}

// cloud.plan's params.
type DaemonCloudPlanParams struct {
	Network string `json:"network,omitempty"`
	CloudPlanArgs
}

// cloud.create's params.
type DaemonCloudCreateParams struct {
	Network string `json:"network,omitempty"`
	CloudCreateParams
}

// The params of a method on one stack: cloud.status, cloud.restart, cloud.update, cloud.start, cloud.stop, cloud.forget
// and cloud.share.
type DaemonCloudStackParams struct {
	Network string `json:"network,omitempty"`
	StackId Id     `json:"stack_id"`
}

// cloud.stacks' params.
type DaemonCloudStacksParams struct {
	DaemonCloudStackParams
	// Only the enclaves this device made that can no longer be finished, from the network's records alone, calling no
	// cloud (CloudWizard.UnfinishedStacks).
	UnfinishedOnly bool `json:"unfinished_only,omitempty"`
}

// cloud.resize's params.
type DaemonCloudResizeParams struct {
	Network     string `json:"network,omitempty"`
	StackId     Id     `json:"stack_id"`
	Shape       string `json:"shape"`
	DataDiskGiB int64  `json:"data_disk_gib,omitempty"`
}

// cloud.facts' params.
type DaemonCloudFactsParams struct {
	Network string `json:"network,omitempty"`
	CloudFactsArgs
}

// cloud.delete's params: DeleteStore is the person's confirmation that the network's store goes with the VM, FactsSha256
// names the server they were shown (cloud.facts).
type DaemonCloudDeleteParams struct {
	Network     string `json:"network,omitempty"`
	StackId     Id     `json:"stack_id"`
	Cloud       string `json:"cloud,omitempty"`
	DeleteStore bool   `json:"delete_store,omitempty"`
	FactsSha256 string `json:"facts_sha256,omitempty"`
	// The person says they removed the stack in the cloud's own console (CloudWizard.DeleteRemoved).
	Removed bool `json:"removed,omitempty"`
}

// cloud.sign_in_begin's params.
type DaemonCloudSignInBeginParams struct {
	Network string `json:"network,omitempty"`
	CloudSignInBeginArgs
}

// cloud.sign_in_end's params: what came back from the sign-in (an authorization code, or AWS's return link).
type DaemonCloudSignInEndParams struct {
	Network  string `json:"network,omitempty"`
	SignInId Id     `json:"sign_in_id"`
	Answer   string `json:"answer"`
}

// cloud.projects' params: the open sign-in, and what came back from it where the device's loopback did not take it.
type DaemonCloudProjectsParams struct {
	Network     string `json:"network,omitempty"`
	SignInId    Id     `json:"sign_in_id"`
	RedirectUrl string `json:"redirect_url,omitempty"`
}

// An act's reply.
type DaemonCloudDoneReply struct {
	Done bool `json:"done"`
}

// The network's wizard for a control call, refusing any other session.
func daemonCloudWizard(backends *DaemonCloudBackends, call *DaemonCall) (*CloudWizard, error) {
	if call.Hello == nil || call.Hello.Mode != DaemonModeControl || call.Sidecar == nil {
		return nil, ErrDaemonCloudControlOnly
	}
	if backends == nil || backends.Wizard == nil {
		return nil, cloudRefusal(CloudCodeNotOffered, "this daemon runs no cloud wizard")
	}
	return backends.Wizard(call.Sidecar)
}

// One method of the wizard: its params decoded into a fresh P, then run.
func daemonCloudMethod[P any](name string, confirm bool, backends *DaemonCloudBackends, run func(ctx context.Context, wizard *CloudWizard, params *P) (any, error)) *DaemonMethod {
	return &DaemonMethod{
		Name:    name,
		Network: true,
		Confirm: confirm,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			wizard, err := daemonCloudWizard(backends, call)
			if err != nil {
				return nil, err
			}
			params := new(P)
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, err
			}
			return run(ctx, wizard, params)
		},
	}
}

// Runs the confirmed steps on the daemon until completion or shutdown. Registration and the shutdown gate share
// the state lock, so shutdown can wait for the last step before releasing the instance.
func (self *Daemon) launchCloudCreate(run func(context.Context)) bool {
	if self == nil {
		return false
	}
	opened := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.ctx.Err() != nil {
			return false
		}
		self.cloudCreateCount += 1
		self.cloudCreates.Add(1)
		return true
	}()
	if !opened {
		return false
	}
	self.touchActivity()
	go func() {
		defer self.cloudCreates.Done()
		defer self.touchActivity()
		defer func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.cloudCreateCount -= 1
			self.lastActivity = self.clock.Now()
			self.lastAsked = self.lastActivity
		}()
		run(self.ctx)
	}()
	return true
}

// The confirmed creation request writes the initial record. The daemon owns the steps after it answers.
func daemonCloudCreateMethod(backends *DaemonCloudBackends) *DaemonMethod {
	return &DaemonMethod{
		Name: DaemonMethodCloudCreate, Network: true, Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			wizard, err := daemonCloudWizard(backends, call)
			if err != nil {
				return nil, err
			}
			params := &DaemonCloudCreateParams{}
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, err
			}
			return wizard.labeled(wizard.create(ctx, &params.CloudCreateParams, call.daemon.launchCloudCreate))
		},
	}
}

// The confirmed restart of an enclave, or its move to the newest image, writes its next incarnation's record, and the
// daemon owns the steps after it answers, as a create's. It answers what cloud.create does, and cloud.create goes on
// with one that waits.
func daemonCloudNextMethod(name string, backends *DaemonCloudBackends, next func(stackId Id) *CloudCreateParams) *DaemonMethod {
	return &DaemonMethod{
		Name: name, Network: true, Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			wizard, err := daemonCloudWizard(backends, call)
			if err != nil {
				return nil, err
			}
			params := &DaemonCloudStackParams{}
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, err
			}
			return wizard.labeled(wizard.create(ctx, next(params.StackId), call.daemon.launchCloudCreate))
		},
	}
}

// The confirmed start of a stack's VM. An enclave's is a restart, whose steps the daemon owns after it answers.
func daemonCloudStartMethod(backends *DaemonCloudBackends) *DaemonMethod {
	return &DaemonMethod{
		Name: DaemonMethodCloudStart, Network: true, Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			wizard, err := daemonCloudWizard(backends, call)
			if err != nil {
				return nil, err
			}
			params := &DaemonCloudStackParams{}
			if err := decodeDaemonSocketParams(call, params); err != nil {
				return nil, err
			}
			return &DaemonCloudDoneReply{Done: true}, wizard.start(ctx, params.StackId, call.daemon.launchCloudCreate)
		},
	}
}

// The cloud methods over backends.
func DaemonCloudMethods(backends *DaemonCloudBackends) []*DaemonMethod {
	picks := newDaemonCloudPicks()
	return append(daemonCloudComparisonMethods(backends), []*DaemonMethod{
		daemonCloudMethod(DaemonMethodCloudClouds, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return wizard.Clouds(), nil
		}),
		daemonCloudMethod(DaemonMethodCloudPlan, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudPlanParams) (any, error) {
			return wizard.Plan(ctx, &params.CloudPlanArgs)
		}),
		daemonCloudMethod(DaemonMethodCloudStatus, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return wizard.Status(ctx, params.StackId)
		}),
		daemonCloudMethod(DaemonMethodCloudStacks, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStacksParams) (any, error) {
			if params.UnfinishedOnly {
				return wizard.UnfinishedStacks(ctx)
			}
			return wizard.Stacks(ctx)
		}),
		daemonCloudMethod(DaemonMethodCloudFacts, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudFactsParams) (any, error) {
			return wizard.Facts(ctx, &params.CloudFactsArgs)
		}),
		daemonCloudSignInMethod(backends, picks),
		daemonCloudSignInStepMethod(DaemonMethodCloudSignInBegin, backends, func(ctx context.Context, call *DaemonCall, wizard *CloudWizard, params *DaemonCloudSignInBeginParams) (any, error) {
			return wizard.SignInBegin(ctx, &params.CloudSignInBeginArgs)
		}),
		daemonCloudSignInStepMethod(DaemonMethodCloudSignInEnd, backends, func(ctx context.Context, call *DaemonCall, wizard *CloudWizard, params *DaemonCloudSignInEndParams) (any, error) {
			return daemonCloudSignInEnd(ctx, picks, call, wizard, params)
		}),
		daemonCloudSignInStepMethod(DaemonMethodCloudProjects, backends, func(ctx context.Context, call *DaemonCall, wizard *CloudWizard, params *DaemonCloudProjectsParams) (any, error) {
			return daemonCloudSignInProjects(ctx, picks, call, wizard, params)
		}),
		daemonCloudCreateMethod(backends),
		daemonCloudNextMethod(DaemonMethodCloudRestart, backends, func(stackId Id) *CloudCreateParams {
			return &CloudCreateParams{StackId: &stackId, restart: true}
		}),
		daemonCloudNextMethod(DaemonMethodCloudUpdate, backends, func(stackId Id) *CloudCreateParams {
			return &CloudCreateParams{StackId: &stackId, update: true}
		}),
		daemonCloudStartMethod(backends),
		daemonCloudMethod(DaemonMethodCloudStop, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return &DaemonCloudDoneReply{Done: true}, wizard.Stop(ctx, params.StackId)
		}),
		daemonCloudMethod(DaemonMethodCloudResize, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudResizeParams) (any, error) {
			return wizard.Resize(ctx, params.StackId, params.Shape, params.DataDiskGiB)
		}),
		daemonCloudMethod(DaemonMethodCloudDelete, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudDeleteParams) (any, error) {
			args := &CloudDeleteArgs{CloudFactsArgs: CloudFactsArgs{StackId: params.StackId, Cloud: params.Cloud}, DeleteStore: params.DeleteStore, FactsSha256: params.FactsSha256, Removed: params.Removed}
			return &DaemonCloudDoneReply{Done: true}, wizard.DeleteConfirmed(ctx, args)
		}),
		daemonCloudMethod(DaemonMethodCloudForget, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return &DaemonCloudDoneReply{Done: true}, wizard.Forget(ctx, params.StackId)
		}),
		daemonCloudMethod(DaemonMethodCloudShare, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return &DaemonCloudDoneReply{Done: true}, wizard.Share(ctx, params.StackId)
		}),
	}...)
}

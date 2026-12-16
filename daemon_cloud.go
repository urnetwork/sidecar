//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !sidecar_page

// The cloud wizard's control methods (STORAGE-814 T65; D-SDK-38's engine half; FS-143, FS-144): what ur and a
// remote-mode app call on the daemon to plan, create and manage a stack in the person's own cloud (cloud_wizard.go).
// cloud.clouds, cloud.plan and cloud.status read; cloud.sign_in_begin, cloud.projects (the places the sign-in lets the
// stack go, QD-1857) and cloud.sign_in_end run only from control;
// cloud.create, cloud.start, cloud.stop, cloud.resize, cloud.delete and cloud.share are Confirm methods, the person's
// acts. Every one is refused outside a control session: no MCP tool or hook reaches a cloud, and ur native-host relays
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
	DaemonMethodCloudSignInBegin = "cloud.sign_in_begin"
	DaemonMethodCloudSignInEnd   = "cloud.sign_in_end"
	DaemonMethodCloudProjects    = "cloud.projects"
	DaemonMethodCloudCreate      = "cloud.create"
	DaemonMethodCloudStart       = "cloud.start"
	DaemonMethodCloudStop        = "cloud.stop"
	DaemonMethodCloudResize      = "cloud.resize"
	DaemonMethodCloudDelete      = "cloud.delete"
	DaemonMethodCloudShare       = "cloud.share"
)

// A cloud method called outside a control session.
var ErrDaemonCloudControlOnly = errors.New("the cloud wizard runs only from a control session: ur or an app")

// What the methods run on: the wizard of a network's Sidecar.
type DaemonCloudBackends struct {
	// The network's wizard; an error refuses the call.
	Wizard func(sidecar *Sidecar) (*CloudWizard, error)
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

// The params of a method on one stack: cloud.status, cloud.start, cloud.stop and cloud.share.
type DaemonCloudStackParams struct {
	Network string `json:"network,omitempty"`
	StackId Id     `json:"stack_id"`
}

// cloud.resize's params.
type DaemonCloudResizeParams struct {
	Network     string `json:"network,omitempty"`
	StackId     Id     `json:"stack_id"`
	Shape       string `json:"shape"`
	DataDiskGiB int64  `json:"data_disk_gib,omitempty"`
}

// cloud.delete's params: DeleteStore is the person's confirmation that the network's store goes with the VM.
type DaemonCloudDeleteParams struct {
	Network     string `json:"network,omitempty"`
	StackId     Id     `json:"stack_id"`
	DeleteStore bool   `json:"delete_store,omitempty"`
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

// The cloud methods over backends.
func DaemonCloudMethods(backends *DaemonCloudBackends) []*DaemonMethod {
	return []*DaemonMethod{
		daemonCloudMethod(DaemonMethodCloudClouds, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return wizard.Clouds(), nil
		}),
		daemonCloudMethod(DaemonMethodCloudPlan, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudPlanParams) (any, error) {
			return wizard.Plan(ctx, &params.CloudPlanArgs)
		}),
		daemonCloudMethod(DaemonMethodCloudStatus, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return wizard.Status(ctx, params.StackId)
		}),
		daemonCloudMethod(DaemonMethodCloudSignInBegin, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudSignInBeginParams) (any, error) {
			return wizard.SignInBegin(ctx, &params.CloudSignInBeginArgs)
		}),
		daemonCloudMethod(DaemonMethodCloudSignInEnd, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudSignInEndParams) (any, error) {
			return wizard.SignInEnd(ctx, params.SignInId, params.Answer)
		}),
		daemonCloudMethod(DaemonMethodCloudProjects, false, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudProjectsParams) (any, error) {
			return wizard.SignInProjects(ctx, params.SignInId, params.RedirectUrl)
		}),
		daemonCloudMethod(DaemonMethodCloudCreate, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudCreateParams) (any, error) {
			return wizard.Create(ctx, &params.CloudCreateParams)
		}),
		daemonCloudMethod(DaemonMethodCloudStart, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return &DaemonCloudDoneReply{Done: true}, wizard.Start(ctx, params.StackId)
		}),
		daemonCloudMethod(DaemonMethodCloudStop, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return &DaemonCloudDoneReply{Done: true}, wizard.Stop(ctx, params.StackId)
		}),
		daemonCloudMethod(DaemonMethodCloudResize, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudResizeParams) (any, error) {
			return wizard.Resize(ctx, params.StackId, params.Shape, params.DataDiskGiB)
		}),
		daemonCloudMethod(DaemonMethodCloudDelete, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudDeleteParams) (any, error) {
			return &DaemonCloudDoneReply{Done: true}, wizard.Delete(ctx, params.StackId, params.DeleteStore)
		}),
		daemonCloudMethod(DaemonMethodCloudShare, true, backends, func(ctx context.Context, wizard *CloudWizard, params *DaemonCloudStackParams) (any, error) {
			return &DaemonCloudDoneReply{Done: true}, wizard.Share(ctx, params.StackId)
		}),
	}
}

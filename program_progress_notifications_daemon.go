//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's finish-notice methods (DESIGN-UI Q-UI-99, T14's "Tell me when it finishes"), registered by ur daemon
// beside the program methods (program_daemon.go) and called by ur program notify and a remote-mode app. Like those,
// each runs from a local control session alone and acts on one network: its network argument, else .ur's, else the
// only one the daemon hosts.
//
//	program.notify    {program, notify?}: the switch as it stands; with notify, the person's act that turns it on or
//	                  off (DaemonProgramNotifyReply)
//	program.finishes  {acknowledge?}: settles the notices the caller has shown, then answers the member's notices still
//	                  pending, identifiers and a reason alone (DaemonProgramFinishesReply)
//
// Turning the switch is refused to a caller under a harness unless ur confirmed it on /dev/tty, as program.favorite
// is (ErrProgramPersonAct). Reading the switch and the notices is not a person's act, as program.list is not.
// NewDaemonProgramFinishMethods builds the same methods over a notifier the caller holds.

package sidecar

import (
	"context"
	"fmt"
)

// The local control methods.
const (
	DaemonMethodProgramNotify   = "program.notify"
	DaemonMethodProgramFinishes = "program.finishes"
)

// program.notify's params: the program, and notify to turn its switch on or off; without notify, a read.
type DaemonProgramNotifyParams struct {
	Network string `json:"network,omitempty"`
	Program string `json:"program"`
	Notify  *bool  `json:"notify,omitempty"`
}

// program.notify's answer: the switch as it stands.
type DaemonProgramNotifyReply struct {
	Notify bool `json:"notify"`
}

// program.finishes's params: the notices the caller has shown, settled before the pending ones are read.
type DaemonProgramFinishesParams struct {
	Network     string                 `json:"network,omitempty"`
	Acknowledge []*ProgramFinishNotice `json:"acknowledge,omitempty"`
}

// program.finishes's answer: the notices still pending, in no particular order.
type DaemonProgramFinishesReply struct {
	Finishes []*ProgramFinishNotice `json:"finishes"`
}

// The finish-notice methods ur daemon registers on its hosted networks.
func ProgramFinishDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	return programFinishDaemonMethods(func(ctx context.Context, call *DaemonCall, network string) (*ProgramFinishNotifier, error) {
		networkId, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		sidecar, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		return sidecar.ProgramFinishNotifier()
	}, programDaemonUnderHarness(daemon))
}

// What the finish-notice methods are built on outside ur daemon.
type DaemonProgramFinishArgs struct {
	// Required: the notifier every call's network reaches.
	Notifier *ProgramFinishNotifier
	// Whether a call's process runs under a harness; nil reads every caller as one, so only a confirmed call turns the
	// switch.
	HarnessAncestor func(ctx context.Context, call *DaemonCall) bool
}

// The same methods over args' notifier, as a host's tests serve them.
func NewDaemonProgramFinishMethods(args *DaemonProgramFinishArgs) []*DaemonMethod {
	if args == nil || args.Notifier == nil {
		return nil
	}
	underHarness := args.HarnessAncestor
	if underHarness == nil {
		underHarness = func(ctx context.Context, call *DaemonCall) bool { return true }
	}
	notifier := args.Notifier
	return programFinishDaemonMethods(func(ctx context.Context, call *DaemonCall, network string) (*ProgramFinishNotifier, error) {
		return notifier, nil
	}, underHarness)
}

// The methods over the notifier a call's network reaches.
func programFinishDaemonMethods(notifierOf func(ctx context.Context, call *DaemonCall, network string) (*ProgramFinishNotifier, error),
	underHarness func(ctx context.Context, call *DaemonCall) bool) []*DaemonMethod {
	source := &programDaemonSource{underHarness: underHarness}
	return []*DaemonMethod{
		{Name: DaemonMethodProgramNotify, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramNotifyParams
			if err := programDaemonParams(call, DaemonMethodProgramNotify, &params); err != nil {
				return nil, err
			}
			id, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			if params.Notify != nil {
				if err := programPersonAct(ctx, call, source); err != nil {
					return nil, err
				}
			}
			notifier, err := notifierOf(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			if params.Notify != nil {
				if err := notifier.SetNotify(id, *params.Notify); err != nil {
					return nil, err
				}
			}
			notify, err := notifier.Notify(id)
			if err != nil {
				return nil, err
			}
			return &DaemonProgramNotifyReply{Notify: notify}, nil
		}},
		{Name: DaemonMethodProgramFinishes, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramFinishesParams
			if err := programDaemonParams(call, DaemonMethodProgramFinishes, &params); err != nil {
				return nil, err
			}
			notifier, err := notifierOf(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			for _, notice := range params.Acknowledge {
				if err := notifier.Acknowledge(notice); err != nil {
					return nil, fmt.Errorf("%s: %w", DaemonMethodProgramFinishes, err)
				}
			}
			finishes, err := notifier.Pending()
			if err != nil {
				return nil, err
			}
			return &DaemonProgramFinishesReply{Finishes: finishes}, nil
		}},
	}
}

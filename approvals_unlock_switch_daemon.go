//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The admins' switch for approving with a computer's own unlock, over ur daemon (acl_unlock_switch.go; owner decisions
// 1151, 1209), for the page where a Team's rules are changed:
//
//	approvals.unlock.policy        what the network's policy says, for every member. With "on" it also answers the plan
//	                               that turns the switch, whose digest goes back with the save. Changes nothing
//	approvals.unlock.set           turns it, a Confirm method in control mode, against that digest, refused under a
//	                               harness as the policy's other saves are. The policy's own save decides who may:
//	                               anyone else is told that this device changes no policy
//
// Neither asks for an unlock: the switch approves no request.

package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
)

const (
	DaemonMethodApprovalsUnlockPolicy = "approvals.unlock.policy"
	DaemonMethodApprovalsUnlockSet    = "approvals.unlock.set"
)

// Params that do not say on or off, or carry no digest of the plan that was shown.
var ErrApprovalsUnlockPolicyInvalid = errors.New("the switch takes on or off and the digest of the change that was shown")

// Both methods' params.
type DaemonApprovalsUnlockPolicyParams struct {
	Network string `json:"network,omitempty"`
	On      *bool  `json:"on,omitempty"`
	// The confirmed plan's, hex: the set method's alone.
	Digest string `json:"digest,omitempty"`
}

// What turning the switch would do.
type DaemonApprovalsUnlockPolicyChange struct {
	On     bool   `json:"on"`
	Digest string `json:"digest"`
	// The policy already says so, and nothing would be signed.
	Unchanged bool `json:"unchanged,omitempty"`
	// This device can show the change and not save it.
	PreviewOnly bool `json:"preview_only,omitempty"`
	// The document's own tests that fail, which refuse any save of it.
	FailedTests int `json:"failed_tests,omitempty"`
	// What the save leaves out, its signers or pushers not ones who may change it, and what others pushed that it
	// publishes too (AclSavePlan). The digest covers both.
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
	Pending []*ConfigLeftOutRecord `json:"pending,omitempty"`
}

// Both methods' reply.
type DaemonApprovalsUnlockPolicyReply struct {
	State AclUnlockState `json:"state"`
	// The network has no access policy: each person decides at the prompt, and there is no switch to turn.
	NoPolicy bool `json:"no_policy,omitempty"`
	// The requests rules that say otherwise than the state (AclUnlockSwitch.Rules).
	Rules  []Id                               `json:"rules,omitempty"`
	Change *DaemonApprovalsUnlockPolicyChange `json:"change,omitempty"`
	// What the set method's save left out.
	LeftOut []*ConfigLeftOutRecord `json:"left_out,omitempty"`
}

// The two methods. hosted lists the daemon's networks.
func DaemonApprovalsUnlockPolicyMethods(hosted func() []DaemonNetwork) []*DaemonMethod {
	return []*DaemonMethod{
		{Name: DaemonMethodApprovalsUnlockPolicy, Network: true, Handler: daemonApprovalsUnlockPolicy},
		{Name: DaemonMethodApprovalsUnlockSet, Network: true, Confirm: true, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			if !daemonCallFromApp(call) || harnessDaemonHostedAncestor(ctx, call, hosted, (*Sidecar).HarnessAncestor) {
				return nil, ErrSidecarActMode
			}
			return daemonApprovalsUnlockPolicySet(ctx, call)
		}},
	}
}

// Where the unlock switch stands, as the daemon answers it.
func daemonApprovalsUnlockPolicyReply(sidecar *Sidecar) (*DaemonApprovalsUnlockPolicyReply, error) {
	view, err := sidecar.ApprovalUnlockSwitch()
	if err != nil {
		return nil, err
	}
	return &DaemonApprovalsUnlockPolicyReply{State: view.State, NoPolicy: view.NoPolicy, Rules: view.Rules}, nil
}

// Answers where the unlock switch stands and, when asked about a change, what saving it would do, without saving it.
func daemonApprovalsUnlockPolicy(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonApprovalsUnlockPolicyParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil || params.Digest != "" {
		return nil, ErrApprovalsUnlockPolicyInvalid
	}
	reply, err := daemonApprovalsUnlockPolicyReply(call.Sidecar)
	if err != nil || params.On == nil {
		return reply, err
	}
	plan, unchanged, err := call.Sidecar.PlanApprovalUnlockSwitch(ctx, *params.On)
	if err != nil {
		return nil, err
	}
	reply.Change = &DaemonApprovalsUnlockPolicyChange{
		On: *params.On, Digest: hex.EncodeToString(plan.Digest[:]), Unchanged: unchanged, PreviewOnly: plan.PreviewOnly,
		FailedTests: len(plan.Tests.Failures), LeftOut: plan.LeftOut, Pending: plan.Pending,
	}
	return reply, nil
}

// Saves a previewed change to the unlock switch, for a call that may ask; the digest names the preview.
func daemonApprovalsUnlockPolicySet(ctx context.Context, call *DaemonCall) (any, error) {
	params := &DaemonApprovalsUnlockPolicyParams{}
	if err := decodeDaemonSocketParams(call, params); err != nil || params.On == nil {
		return nil, ErrApprovalsUnlockPolicyInvalid
	}
	digest, err := hex.DecodeString(params.Digest)
	if err != nil || len(digest) != 32 {
		return nil, ErrApprovalsUnlockPolicyInvalid
	}
	leftOut, err := call.Sidecar.ConfigSaveLeftOut(func() error {
		_, err := call.Sidecar.SaveApprovalUnlockSwitch(ctx, *params.On, [32]byte(digest), SidecarActConfirmed)
		return err
	})
	if err != nil {
		return nil, err
	}
	// what this device's policy says may stand behind the save for a moment, so the answer is what was saved
	state := AclUnlockOff
	if *params.On {
		state = AclUnlockOn
	}
	return &DaemonApprovalsUnlockPolicyReply{State: state, LeftOut: leftOut}, nil
}

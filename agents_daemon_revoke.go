//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// agents.revoke (DESIGN §5.5, D-CORE-6, owner decision 285; DESIGN-COMPUTE §20.5): what ur agents revoke calls. The
// person ends the registration an agent's name holds on this device: AgentRevoke deletes its subkey, so this daemon
// signs nothing more as that agent, the agents client retires its card, and its registration's leave to write to
// support without asking (support_auto.go) ends with it. A session under the same name registers as a new agent.
//
//	who     the person alone, confirmed on /dev/tty or in an app's UI (D-CORE-13). A caller with a harness process
//	        among its ancestors is refused whatever answered it, so no agent ends another's registration, or its own
//	        to shed what readers know of it
//	where   this device's registrations only: the act is local and no record (owner decision 285). An agent on
//	        another device is revoked there, and a tagged agent of its own by ur admin agents revoke

package sidecar

import (
	"context"
	"errors"
)

// The method's name.
const DaemonMethodAgentsRevoke = "agents.revoke"

var (
	// No agent of the name has a registration on this device, or its registration ended already.
	ErrAgentUnregistered = errors.New("no agent of that name is registered on this device: ur agents ls names each agent's device")
	// A caller under a harness, or one whose ancestry the daemon cannot read.
	ErrDaemonAgentsRevokeHarness = errors.New("agents: only a person ends an agent's registration, from a terminal or an app of their own")
)

// agents.revoke's params.
type DaemonAgentsRevokeParams struct {
	Network string `json:"network,omitempty"`
	// The agent's name on this device.
	Agent string `json:"agent"`
}

// agents.revoke's answer: the registration that ended.
type DaemonAgentsRevokeReply struct {
	Agent   string `json:"agent"`
	AgentId string `json:"agent_id"`
}

// Ends the registration label holds in this sidecar (AgentRevoke) and answers its id; ErrAgentUnregistered where it
// holds none, which registers nothing.
func (self *Sidecar) RevokeAgentLabel(label string) (Id, error) {
	agentId, err := self.resolveAgentId(label, false)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return Id{}, ErrAgentUnregistered
	}
	if err != nil {
		return Id{}, err
	}
	if err := self.AgentRevoke(agentId); err != nil {
		return Id{}, err
	}
	return agentId, nil
}

// The method, its callers' ancestry told by underHarness.
func daemonAgentsRevokeMethod(underHarness func(ctx context.Context, call *DaemonCall) bool) *DaemonMethod {
	return &DaemonMethod{
		Name:    DaemonMethodAgentsRevoke,
		Network: true,
		Confirm: true,
		Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			params := &DaemonAgentsRevokeParams{}
			if err := decodeDaemonAgentsParams(call, params); err != nil {
				return nil, err
			}
			if call.Sidecar == nil {
				return nil, ErrDaemonAgentsParams
			}
			if !call.Confirmed || underHarness(ctx, call) {
				return nil, ErrDaemonAgentsRevokeHarness
			}
			agentId, err := call.Sidecar.RevokeAgentLabel(params.Agent)
			if err != nil {
				return nil, err
			}
			return &DaemonAgentsRevokeReply{Agent: params.Agent, AgentId: agentId.String()}, nil
		},
	}
}

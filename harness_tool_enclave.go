//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The local profile can ask for an agents' enclave. Indexers are
// exclusive to the person's network controls.
package sidecar

import (
	"context"
	"encoding/json"
)

// Only the saved name selects a current target.
type enclaveToolName struct {
	Name string `json:"name"`
}

// These tools have no process, terminal, signing or admission API.
type harnessEnclaveTool struct {
	harness                         *Harness
	name, description, tier, schema string
}

// Register the desktop and app tools, never the enclave profile.
func init() {
	const named = `{"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":false}`
	const create = `{"type":"object","properties":{"name":{"type":"string"},"shape":{"type":"string"},"provider":{"type":"string"},"egress":{"type":"string"},"reserve_month":{"type":"boolean"}},"required":["name","shape"],"additionalProperties":false}`
	for _, item := range []harnessEnclaveTool{
		{name: "enclave_list", description: "List your agents’ enclaves and their verified status.", tier: HarnessToolTierRead, schema: `{"type":"object","properties":{},"additionalProperties":false}`},
		{name: "enclave_create", description: "Request approval to create a named agents’ enclave for the reviewed machine and price.", tier: HarnessToolTierOutward, schema: create},
		{name: "enclave_start", description: "Request approval to start a stopped agents’ enclave under its current terms.", tier: HarnessToolTierOutward, schema: named},
		{name: "enclave_stop", description: "Stop a named agents’ enclave. A run that read untrusted data must wait for the person.", tier: HarnessToolTierWrite, schema: named},
		{name: "enclave_delete", description: "Request approval to remove a named agents’ enclave.", tier: HarnessToolTierOutward, schema: named},
	} {
		RegisterHarnessTool(&HarnessToolSpec{Name: item.name, Profiles: []HarnessProfile{HarnessProfileLocal}, BuiltIn: true,
			New: func(h *Harness) (HarnessTool, error) {
				if h == nil {
					return nil, ErrHarnessToolOff
				}
				tool := item
				tool.harness = h
				return &tool, nil
			}})
	}
}

// Resolve a native agent that is still in this Harness under exactly
// this id and run. A detached or replaced caller cannot borrow a gate.
func (self *Harness) enclaveCall(ctx context.Context, call *HarnessCall) (*EnclaveTools, error) {
	if self == nil || call == nil || call.run == nil || call.agent == nil || call.agent.harness != self || call.agent.id != call.agentId ||
		call.agent.lifeCtx == nil || call.agent.profile != call.profile || call.run.AgentId() != call.agentId || call.toolCallId == "" {
		return nil, ErrSidecarGateDenied
	}
	runs, ok := self.runs.(*harnessSidecarRuns)
	if !ok || runs == nil || runs.sidecar == nil {
		return nil, ErrSidecarGateDenied
	}
	active := func(ctx context.Context) bool {
		agent, ok := self.Agent(call.agentId)
		if !ok || agent != call.agent || ctx.Err() != nil || call.agent.lifeCtx.Err() != nil {
			return false
		}
		call.agent.stateLock.Lock()
		defer call.agent.stateLock.Unlock()
		return !call.agent.closed && call.agent.run == call.run
	}
	return runs.sidecar.EnclaveTools(ctx, call.run.Id(), call.agentId, active, call.run.Taint)
}

// The registered name.
func (self *harnessEnclaveTool) Name() string { return self.name }

// The fixed declaration seen by the model.
func (self *harnessEnclaveTool) Description() string { return self.description }

// Reject all role and authority fields at both layers.
func (self *harnessEnclaveTool) Schema() []byte { return []byte(self.schema) }

// Changes to one machine share its key and serialize.
func (self *harnessEnclaveTool) Mode() string { return HarnessToolSequential }

// Only the read and stop do not have outward effects.
func (self *harnessEnclaveTool) Tier() string { return self.tier }

// Validate the exact field set before assembling the device review.
func (self *harnessEnclaveTool) Outward(ctx context.Context, call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
	if call == nil || call.profile != HarnessProfileLocal || call.toolName != self.name || call.tier != HarnessToolTierOutward {
		return nil, ErrHarnessToolUngated
	}
	tools, err := self.harness.enclaveCall(ctx, call)
	if err != nil {
		return nil, err
	}
	if self.name == "enclave_create" || self.name == "enclave_start" {
		if err := tools.resumeLaunch(call); err != nil {
			return nil, err
		}
		defer func() { call.enclaveLaunch = tools.pending }()
	}
	if self.name == "enclave_create" {
		var in EnclaveToolCreate
		if !sshControlFields(args, &in, "name", "shape", "provider", "egress", "reserve_month") {
			return nil, ErrSidecarActionInvalid
		}
		tools.proposal = call.agent.enclaveProposal()
		return tools.Create(ctx, in)
	}
	var in enclaveToolName
	if !sshControlFields(args, &in, "name") {
		return nil, ErrSidecarActionInvalid
	}
	switch self.name {
	case "enclave_start":
		return tools.Start(ctx, in.Name)
	case "enclave_delete":
		return tools.Delete(ctx, in.Name)
	}
	return nil, ErrHarnessToolUngated
}

// A call that waited for its approval takes up the request it announced then, and never files another.
func (self *EnclaveTools) resumeLaunch(call *HarnessCall) error {
	if call.enclaveLaunch == nil && len(call.announcedApprovals) == 0 {
		return nil
	}
	if len(call.announcedApprovals) != 1 || self.ContinueLaunch(call.announcedApprovals[0], call.enclaveLaunch) != nil {
		return ErrApprovalRefused
	}
	return nil
}

// The request to start the enclave name that call asks for, whatever its tool.
func (self *Harness) enclaveStartRequest(ctx context.Context, call *HarnessCall, name string) (*HarnessAuthorizeRequest, error) {
	tools, err := self.enclaveCall(ctx, call)
	if err != nil {
		return nil, err
	}
	if err := tools.resumeLaunch(call); err != nil {
		return nil, err
	}
	defer func() { call.enclaveLaunch = tools.pending }()
	return tools.Start(ctx, name)
}

// An O effect ran at spend. Its outcome never authorizes a second
// launch, nor is a signed command or its target key returned.
func (self *harnessEnclaveTool) Execute(ctx context.Context, id string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call == nil || call.profile != HarnessProfileLocal || call.toolName != self.name || call.toolCallId != id || call.tier != self.tier {
		return nil, ErrSidecarGateDenied
	}
	tools, err := self.harness.enclaveCall(ctx, call)
	if err != nil {
		return nil, err
	}
	switch self.name {
	case "enclave_list":
		if !sshControlFields(args, &struct{}{}) {
			return nil, ErrSidecarActionInvalid
		}
		cards, err := tools.Cards(ctx, "")
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(cards)
		if err != nil {
			return nil, err
		}
		return &HarnessToolResult{Text: string(raw), Details: raw, Trust: HarnessToolTrusted}, nil
	case "enclave_stop":
		var in enclaveToolName
		if !sshControlFields(args, &in, "name") {
			return nil, ErrSidecarActionInvalid
		}
		if err := tools.stop(ctx, in.Name, call); err != nil {
			return nil, err
		}
		return &HarnessToolResult{Text: "The enclave stop was requested.", Trust: HarnessToolTrusted}, nil
	case "enclave_create", "enclave_start", "enclave_delete":
		if call.tier == HarnessToolTierOutward && call.outcome != nil && call.outcome.State == ApprovalOutcomeDone && call.outcome.Err == nil {
			return &HarnessToolResult{Text: "The approved enclave action was completed.", Trust: HarnessToolTrusted}, nil
		}
	}
	return nil, ErrHarnessToolUngated
}

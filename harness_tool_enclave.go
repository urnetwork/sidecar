//go:build !ios_extension && !sidecar_http && !js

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
	if self.name == "enclave_delete" {
		var in enclaveToolName
		if !sshControlFields(args, &in, "name") {
			return nil, ErrSidecarActionInvalid
		}
		tools, err := self.harness.enclaveCall(ctx, call)
		if err != nil {
			return nil, err
		}
		return tools.Delete(ctx, in.Name)
	}
	if self.name == "enclave_create" {
		var in EnclaveToolCreate
		if !sshControlFields(args, &in, "name", "shape", "provider", "egress", "reserve_month") {
			return nil, ErrSidecarActionInvalid
		}
		return self.harness.enclaveLaunchRequest(ctx, call, func(tools *EnclaveTools) (*HarnessAuthorizeRequest, error) { return tools.Create(ctx, in) })
	}
	if self.name != "enclave_start" {
		return nil, ErrHarnessToolUngated
	}
	var in enclaveToolName
	if !sshControlFields(args, &in, "name") {
		return nil, ErrSidecarActionInvalid
	}
	return self.harness.enclaveLaunchRequest(ctx, call, func(tools *EnclaveTools) (*HarnessAuthorizeRequest, error) { return tools.Start(ctx, in.Name) })
}

// The request of one launch or start that call asks for. A call that waited for its approval takes up the request it
// announced then, and never files another.
func (self *Harness) enclaveLaunchRequest(ctx context.Context, call *HarnessCall, ask func(tools *EnclaveTools) (*HarnessAuthorizeRequest, error)) (*HarnessAuthorizeRequest, error) {
	tools, err := self.enclaveCall(ctx, call)
	if err != nil {
		return nil, err
	}
	if call.enclaveLaunch != nil || len(call.announcedApprovals) != 0 {
		if len(call.announcedApprovals) != 1 || tools.ContinueLaunch(call.announcedApprovals[0], call.enclaveLaunch) != nil {
			return nil, ErrApprovalRefused
		}
	}
	defer func() { call.enclaveLaunch = tools.pending }()
	return ask(tools)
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

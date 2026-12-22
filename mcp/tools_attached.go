//go:build !js && !ios && !android && !sdk_mobile_bind

// Attached task tools, §15.2. The MCP client can request a task but cannot
// attest its own origin, acknowledge disclosures, or answer permissions.

package mcp

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/urnetwork/sidecar"
)

// The only trusted strings returned here are daemon-created identifiers
// and fixed status words. Provider output and labels are always fenced.
type mcpAttachedResult struct {
	Status     string `json:"status"`
	ApprovalId string `json:"approval_id,omitempty"`
	Run        string `json:"run,omitempty"`
	Untrusted  string `json:"untrusted,omitempty"`
}

// Bind the exact filed use to the authenticated MCP session. Unlike a
// calendar proposal, an attached task is always a kind-24 device action.
func mcpAttachedAuthorize(ctx context.Context, call *McpCall, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
	if call == nil || request == nil || request.Kind != sidecar.SidecarActionTaintedSend || request.Action == nil ||
		request.Action.Action.GetDeviceAction() == nil || request.Effect == nil || call.RunId == (sidecar.Id{}) {
		return nil, sidecar.ErrAgentSendOutward
	}
	authorizer, ok := call.Network.(mcpAuthorizer)
	if !ok {
		return nil, errMcpAgentsUnavailable
	}
	runId := call.RunId
	action, err := sidecar.NewSidecarAction(request.Action, request.PolicyRisk, request.AgentAskedRisk, &runId, mcpCallAgentId(call))
	if err != nil {
		return nil, err
	}
	if action.Kind != request.Kind {
		return nil, sidecar.ErrSidecarActionInvalid
	}
	action.Effect = request.Effect
	if err := authorizer.Authorize(ctx, action, nil); err != nil {
		return nil, err
	}
	return action.Outcome, nil
}

// Exact tool structs also determine the MCP input schemas. No generic
// function forwarding arbitrary JSON is exposed by the catalog.
func addAttachedTask[In any](catalog *McpCatalog, sessions *mcpAgentsSessions, spec *sidecar.AgentToolSpec) {
	row, ok := mcpAgentsDesignRow(spec.Name)
	if !ok {
		return
	}
	AddTool(catalog, &McpToolSpec[In]{Name: spec.Name, Tier: row.tier, MayAct: row.mayAct, Description: spec.Description,
		Access: func(call *McpCall, in *In) ([]McpAccess, error) { return nil, nil },
	}, func(ctx context.Context, call *McpCall, in *In, result *McpResult) (*mcpAttachedResult, error) {
		tools, caller, err := mcpAgentsOf(call, result, sessions)
		if err != nil {
			return nil, err
		}
		caller.RunId = call.RunId
		caller.Tainted = func() bool { return true }
		caller.LimitedUse = call.LimitedUse
		caller.Authorize = func(ctx context.Context, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
			return mcpAttachedAuthorize(ctx, call, request)
		}
		result.SetSource("attached session")
		data, err := json.Marshal(in)
		if err != nil {
			return nil, errMcpAgentsArguments
		}
		answer, err := tools.AttachedTask(ctx, caller, spec.Name, data, func(_ string, text string) string { return result.Fence(text) })
		if err != nil {
			var pending *sidecar.ApprovalPendingError
			if errors.As(err, &pending) {
				return &mcpAttachedResult{Status: "approval_pending", ApprovalId: pending.ApprovalId.String()}, nil
			}
			if refusal, ok := errors.AsType[*sidecar.AttachedModelRefusal](err); ok {
				return nil, NewMcpError(McpCodeRefused, refusal.Error(), false)
			}
			switch err.Error() {
			case "disclosure_required", "service_model", "stale", "no_such_offer", "not_own_device", "invalid_request":
				return nil, NewMcpError(McpCodeRefused, err.Error(), false)
			}
			return nil, mcpAgentsError(err)
		}
		if answer.Untrusted {
			return &mcpAttachedResult{Status: "read", Untrusted: answer.Text}, nil
		}
		raw, err := json.Marshal(answer.Data)
		if err != nil {
			return nil, errMcpAgentsUnavailable
		}
		var receipt struct {
			Run string `json:"run"`
		}
		if json.Unmarshal(raw, &receipt) != nil {
			return nil, errMcpAgentsUnavailable
		}
		if _, err := sidecar.ParseAgentThreadId(receipt.Run); err != nil {
			return nil, errMcpAgentsUnavailable
		}
		return &mcpAttachedResult{Status: "sent", Run: receipt.Run}, nil
	})
}

// Share the session's registered agent with agent_register and agent_inbox.
func addAttachedTools(catalog *McpCatalog, sessions *mcpAgentsSessions) {
	for _, spec := range sidecar.AttachedTaskSpecs() {
		switch spec.Name {
		case "harness_models":
			addAttachedTask[sidecar.AttachedModelsInput](catalog, sessions, spec)
		case "harness_run":
			addAttachedTask[sidecar.AttachedTaskInput](catalog, sessions, spec)
		case "harness_run_wait":
			addAttachedTask[sidecar.AttachedTaskWait](catalog, sessions, spec)
		case "harness_run_steer":
			addAttachedTask[sidecar.AttachedTaskSteer](catalog, sessions, spec)
		case "harness_run_stop":
			addAttachedTask[sidecar.AttachedTaskStop](catalog, sessions, spec)
		}
	}
}

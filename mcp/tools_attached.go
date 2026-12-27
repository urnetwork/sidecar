//go:build !js && !ios && !android && !sdk_mobile_bind

// The run tools' attached sessions, §15.2: a task for another harness's session
// goes through here (tools_harness_run.go registers the five tools and sends the
// calls that name one). The MCP client can request a task but cannot attest its
// own origin, acknowledge disclosures, or answer permissions.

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
	call.noteUse(action.Outcome)
	return action.Outcome, nil
}

// Runs one attached operation of the five by its name, on the session's own
// registered agent. The caller builds in from its own typed arguments: no
// function forwarding arbitrary JSON is exposed by the catalog.
func mcpAttachedTask(ctx context.Context, call *McpCall, result *McpResult, sessions *mcpAgentsSessions, name string, in any) (*mcpAttachedResult, error) {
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
	result.SetSource("connected harness")
	data, err := json.Marshal(in)
	if err != nil {
		return nil, errMcpAgentsArguments
	}
	answer, err := tools.AttachedTask(ctx, caller, name, data, func(_ string, text string) string { return result.Fence(text) })
	if err != nil {
		var pending *sidecar.ApprovalPendingError
		if errors.As(err, &pending) {
			return &mcpAttachedResult{Status: mcpHarnessRunApprovalPending, ApprovalId: pending.ApprovalId.String()}, nil
		}
		if refusal, ok := errors.AsType[*sidecar.AttachedModelRefusal](err); ok {
			return nil, NewMcpError(McpCodeRefused, refusal.Error(), false)
		}
		switch err.Error() {
		case "disclosure_required", "service_model", "stale", "no_such_offer", "invalid_request":
			return nil, NewMcpError(McpCodeRefused, err.Error(), false)
		}
		return nil, mcpAgentsError(err)
	}
	if answer.Untrusted {
		return &mcpAttachedResult{Status: mcpHarnessRunRead, Untrusted: answer.Text}, nil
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
	return &mcpAttachedResult{Status: mcpHarnessRunSent, Run: receipt.Run}, nil
}

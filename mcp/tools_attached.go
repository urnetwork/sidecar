//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The run tools' half that reaches a connected harness's session (§15.2, §7.12; entry 29 items 6 and 7), which
// tools_harness_run.go registers with sidecar's own Harness's half. The MCP client can request a task but cannot
// attest its own origin, acknowledge disclosures, or answer permissions.
//
// A run here is a signed thread of the person's own agents, so nothing of it is kept in the daemon: it is waited on,
// steered and stopped after a restart, and its owner is who signed its opening (AgentsTools' owner check).

package mcp

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The task operations over a person's connected harnesses: *sidecar.AgentsTools's.
type mcpAttachedTasks interface {
	AttachedModels(ctx context.Context, caller *sidecar.AgentsToolCaller, input *sidecar.AttachedModelsInput) ([]*sidecar.AttachedModelChoice, error)
	AttachedStart(ctx context.Context, caller *sidecar.AgentsToolCaller, input *sidecar.AttachedTaskInput) (*sidecar.AttachedTaskStarted, error)
	AttachedProgress(ctx context.Context, caller *sidecar.AgentsToolCaller, run string, timeout time.Duration) (*sidecar.AttachedTaskProgress, error)
	AttachedSteer(ctx context.Context, caller *sidecar.AgentsToolCaller, input *sidecar.AttachedTaskSteer) error
	AttachedStop(ctx context.Context, caller *sidecar.AgentsToolCaller, run string) error
}

// A network whose connected harnesses a test stands in for.
type mcpAttachedTasksNetwork interface {
	attachedTasks() (mcpAttachedTasks, error)
}

// The refusals of a connected harness's half, each led by the code the root gives it.
var (
	errMcpAttachedDisclosure = NewMcpError(McpCodeRefused,
		"disclosure_required: the connected harness's disclosure is not acknowledged; ask your person to acknowledge it, in the app or with ur disclosures", false)
	errMcpAttachedLimited = NewMcpError(McpCodeRefused,
		"service_model: a run that read a service's restricted data sends nothing to a connected harness", false)
	errMcpAttachedStale = NewMcpError(McpCodeRefused,
		"stale: the run ended or its session changed since; read it again with harness_run_wait, or list the open sessions with harness_models", false)
	errMcpAttachedNoOffer = NewMcpError(McpCodeRefused,
		"no_such_offer: no open session of your person's connected harnesses offers this model there; harness_models lists what they offer, and harness \"ur\" runs any other model", false)
	errMcpAttachedOwner = NewMcpError(McpCodeRefused,
		"not_own_device: only your person's own untagged devices and their agents' enclave ask their connected harnesses for a run", false)
	errMcpAttachedInvalid = NewMcpError(McpCodeInvalidArguments,
		"invalid_request: name the task and a model harness_models lists; harness names a connected harness (claude, codex, agy, grok, gemini, copilot), when_busy is auto, new_session or queue", false)
	errMcpAttachedFollowUp = NewMcpError(McpCodeInvalidArguments,
		"invalid_request: this session takes text only after its turn; send it again with mode follow_up", false)
)

// The root's refusal of a connected harness's operation as the tool answers it: constant text, but for the names of
// this release's own harness labels in a closed session's and a model rule's.
func mcpAttachedError(err error) error {
	if refusal, ok := errors.AsType[*sidecar.AttachedModelRefusal](err); ok {
		return NewMcpError(McpCodeRefused, refusal.Error(), false)
	}
	if closed, ok := errors.AsType[*sidecar.AttachedSessionClosedError](err); ok {
		return NewMcpError(McpCodeRefused, "no_such_offer: "+closed.Error()+": ask your person to open one, or name another model", false)
	}
	if required, ok := errors.AsType[*sidecar.DisclosureRequiredError](err); ok {
		if refusal := mcpDisclosureRefusal(required, "Nothing was sent. Pick another model"); refusal != nil {
			return refusal
		}
		return errMcpAttachedDisclosure
	}
	switch {
	case errors.Is(err, sidecar.ErrAttachedTaskOther), errors.Is(err, sidecar.ErrAgentThreadAbsent):
		// another agent's run and a run of no one's answer alike
		return errMcpHarnessUnknownRun
	case errors.Is(err, sidecar.ErrAttachedTaskFollowUp):
		return errMcpAttachedFollowUp
	}
	switch err.Error() {
	case "disclosure_required":
		return errMcpAttachedDisclosure
	case "service_model":
		return errMcpAttachedLimited
	case "stale":
		return errMcpAttachedStale
	case "no_such_offer":
		return errMcpAttachedNoOffer
	case "not_own_device":
		return errMcpAttachedOwner
	case "invalid_request":
		return errMcpAttachedInvalid
	}
	return mcpAgentsError(err)
}

// Binds the exact filed use to the authenticated MCP session. Unlike a calendar proposal, a connected harness's task
// is always a kind-24 device action.
func mcpAttachedAuthorize(ctx context.Context, call *McpCall, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
	if call == nil || request == nil || request.Kind != sidecar.SidecarActionTaintedSend || request.Action == nil ||
		request.Action.Action.GetDeviceAction() == nil || request.Effect == nil || call.RunId == (sidecar.Id{}) {
		return nil, sidecar.ErrAgentSendOutward
	}
	return mcpHarnessAuthorize(call)(ctx, request)
}

// The operations and the caller they act as: the session's agent, whose taint the root records before it returns
// anything untrusted. An MCP session's run counts as tainted for every request and steer, its own mark missing what
// its harness reads by itself (§15.2).
func mcpAttachedTasksOf(call *McpCall, result *McpResult, sessions *mcpAgentsSessions) (mcpAttachedTasks, *sidecar.AgentsToolCaller, error) {
	var tasks mcpAttachedTasks
	var caller *sidecar.AgentsToolCaller
	if network, ok := call.Network.(mcpAttachedTasksNetwork); ok {
		stood, err := network.attachedTasks()
		if err != nil {
			return nil, nil, err
		}
		tasks, caller = stood, mcpAgentsCaller(call, result, sessions)
	} else {
		tools, agent, err := mcpAgentsOf(call, result, sessions)
		if err != nil {
			return nil, nil, err
		}
		tasks, caller = tools, agent
	}
	caller.RunId = call.RunId
	caller.Tainted = func() bool { return true }
	caller.LimitedUse = call.LimitedUse
	caller.Authorize = func(ctx context.Context, request *sidecar.HarnessAuthorizeRequest) (*sidecar.SidecarOutcome, error) {
		return mcpAttachedAuthorize(ctx, call, request)
	}
	return tasks, caller, nil
}

// One session's model as harness_models lists it, and as harness_run answers the sessions a request matched. The
// choices are the root's, one for each effort, a session's together.
func mcpAttachedModels(choices []*sidecar.AttachedModelChoice) []*McpHarnessModel {
	models := []*McpHarnessModel{}
	var previous *sidecar.AttachedModelChoice
	for _, choice := range choices {
		if previous != nil && previous.Name == choice.Name && previous.Session == choice.Session && previous.Device == choice.Device {
			last := models[len(models)-1]
			if !slices.Contains(last.Efforts, choice.Effort) {
				last.Efforts = append(last.Efforts, choice.Effort)
			}
			continue
		}
		state := McpHarnessModelOpen
		switch {
		case choice.Closed:
			state = McpHarnessModelClosed
		case choice.Busy:
			state = McpHarnessModelBusy
		}
		models = append(models, &McpHarnessModel{Model: choice.Name, Efforts: []string{choice.Effort}, Harness: choice.Binary,
			Device: choice.Device, Label: choice.Project, State: state})
		previous = choice
	}
	return models
}

// A model id, an effort or a tool's name as harnesses write them.
var mcpHarnessWordPattern = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+\[\]-]{0,127}$`) })

// A session's word as the answer carries it: as it is where it is one identifier, which harness_run takes back, else
// fenced as any other text of a session's.
func mcpHarnessWord(result *McpResult, word string) string {
	if word == "" || mcpHarnessWordPattern().MatchString(word) {
		return word
	}
	return result.Fence(word)
}

// Fences every text of models that a session, a harness or a member wrote; the call's run is tainted first.
func mcpHarnessFenceModels(ctx context.Context, result *McpResult, models []*McpHarnessModel) error {
	if len(models) == 0 {
		return nil
	}
	if err := result.Untrusted(ctx); err != nil {
		return err
	}
	for _, model := range models {
		model.Model = mcpHarnessWord(result, model.Model)
		for i, effort := range model.Efforts {
			model.Efforts[i] = mcpHarnessWord(result, effort)
		}
		model.Device, model.Label = result.Fence(model.Device), result.Fence(model.Label)
		if model.Grant != nil {
			model.Grant.Member = result.Fence(model.Grant.Member)
		}
	}
	return nil
}

// A connected harness's run, by the agent that asked for it.
type mcpAttachedRun struct {
	tasks  mcpAttachedTasks
	caller *sidecar.AgentsToolCaller
	run    string
}

func (self *mcpAttachedRun) wait(ctx context.Context, timeout time.Duration) (*mcpHarnessRunWaitOut, error) {
	progress, err := self.tasks.AttachedProgress(ctx, self.caller, self.run, timeout)
	if err != nil {
		return nil, mcpAttachedError(err)
	}
	return &mcpHarnessRunWaitOut{HarnessSubagentProgress: progress.HarnessSubagentProgress, Position: progress.Position,
		Reason: progress.Reason}, nil
}

func (self *mcpAttachedRun) steer(ctx context.Context, call *McpCall, text string, followUp bool) (string, error) {
	mode := mcpHarnessRunModeSteer
	if followUp {
		mode = mcpHarnessRunModeFollowUp
	}
	if err := self.tasks.AttachedSteer(ctx, self.caller, &sidecar.AttachedTaskSteer{Run: self.run, Text: text, Mode: mode}); err != nil {
		if _, pending := errors.AsType[*sidecar.ApprovalPendingError](err); pending {
			return "", err
		}
		return "", mcpAttachedError(err)
	}
	return mcpHarnessRunSent, nil
}

func (self *mcpAttachedRun) stop(ctx context.Context) (string, error) {
	if err := self.tasks.AttachedStop(ctx, self.caller, self.run); err != nil {
		return "", mcpAttachedError(err)
	}
	return mcpHarnessRunSent, nil
}

// Whether the call's network has agents at all, whose sessions a run could go to.
func mcpAttachedReach(call *McpCall) bool {
	if call == nil || call.Network == nil {
		return false
	}
	if _, stood := call.Network.(mcpAttachedTasksNetwork); stood {
		return true
	}
	_, ok := call.Network.(mcpAgentsNetwork)
	return ok
}

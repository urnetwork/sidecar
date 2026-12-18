//go:build !js && !ios && !android && !sdk_mobile_bind

// Sidecar's Harness as a subagent of a connected harness (DESIGN-MCP.md §51.11; D-AG-24, R-AG-18; CO-160): through the
// local `ur mcp`, a connected harness hands a task to sidecar's own Harness with harness_run and harness: "ur", as it
// would to a subagent of its own, and drives it with harness_run_wait, harness_run_steer and harness_run_stop.
//
// AdmitMcpSubagent decides, before anything starts, whether the run may start and how:
//
//	harness   "ur" names sidecar's Harness; on: "enclave" implies it
//	on        "" is this device's daemon; "enclave" the network's MCP enclave; anything else another of the person's
//	          devices (§7.10's remote Harness)
//	model     any the network can use (McpSubagentModels.Usable: local models, TEE and direct models on the session
//	          agent's budget, a granted model server, a Team member's granted harness model, the person's plans outside
//	          a limited_use run), refused before the run starts with why; never one the asking session itself offers,
//	          so the subagent can't call back into its asker
//	depth     a subagent's own subagents nest to Harness.SubagentDepthMax, default 2, and no deeper
//	taint     the run starts tainted, whatever the asker's own taint, so its outward actions ask (§7.8, §16.3, §27)
//	tier      W on the session's own device, since the run itself carries the taint; O, outward kind 24, on another
//	          device or the enclave (entry 29 item 6)
//
// The run tools themselves, and the Harness's run start, are DESIGN-SECOND-PASS.md entry 29's and entry 22's, which
// land with the second pass: harness_run's handler calls AdmitMcpSubagent for harness: "ur" and starts the admitted run
// through McpSubagentRuns, its record naming the asking session's agent and harness (McpSubagentStart.Asker). Until
// then this file is the admission alone, behind these interfaces.

package mcp

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// The Harness named by harness_run's harness for sidecar's own (§51.11).
const McpSubagentHarness = "ur"

// harness_run's on for the network's MCP enclave.
const McpSubagentOnEnclave = "enclave"

// Harness.SubagentDepthMax's default: a subagent's own subagents nest this deep, and no deeper (§51.11).
const DefaultHarnessSubagentDepthMax = 2

// The outward kind of a subagent started on another device or the enclave: tainted_send (entry 29 item 6).
const McpSubagentOutwardKind = 24

// harness_run's arguments for sidecar's Harness.
type McpSubagentRequest struct {
	Harness string
	Task    string
	Model   string
	Effort  string
	// "" for this device's daemon, McpSubagentOnEnclave, or another of the person's devices
	On string
	// the run is limited_use (§30): the person's plans are never used in it
	LimitedUse bool
}

// The session that asks: its agent and harness, which the run's record names, the models it offers itself, and how
// deep it is in subagents already (0 for a connected harness's own session).
type McpSubagentAsker struct {
	Agent         string
	Harness       string
	OfferedModels []string
	Depth         int
}

// What the network can run a model on.
type McpSubagentModels interface {
	// nil when the network can use model for a run of this kind, else why not, said to the asker
	Usable(ctx context.Context, model string, limitedUse bool) error
}

// An admitted subagent run, ready to start.
type McpSubagentStart struct {
	Request McpSubagentRequest
	Asker   McpSubagentAsker
	// always true: the subagent starts tainted
	Tainted bool
	// the run's own depth, the asker's plus one
	Depth int
	// W on this device; O on another device or the enclave
	Tier McpTier
	// McpSubagentOutwardKind when Tier is O, else 0
	OutwardKind int
}

// Starts an admitted run in sidecar's Harness, where it is targeted, answering its id at once; the progress, prompts
// and result come back through harness_run_wait. The second pass's run start implements it.
type McpSubagentRuns interface {
	Start(ctx context.Context, start *McpSubagentStart) (runId string, err error)
}

// Why a subagent run is refused before it starts.
var (
	ErrMcpSubagentNotUr         = errors.New("on: \"enclave\" runs sidecar's own Harness: harness must be \"ur\" or omitted")
	ErrMcpSubagentNoTask        = errors.New("a subagent run needs a task and a model")
	ErrMcpSubagentAskerOffers   = errors.New("the asking session offers this model itself: a subagent never runs on its asker's models")
	ErrMcpSubagentTooDeep       = errors.New("the subagent depth limit (Harness.SubagentDepthMax) is reached")
	ErrMcpSubagentModelUnusable = errors.New("the network can't use this model for this run")
)

// Whether a harness_run names sidecar's Harness: harness "ur", or on the enclave, which implies it.
func McpSubagentRequested(request *McpSubagentRequest) bool {
	return request.Harness == McpSubagentHarness || request.On == McpSubagentOnEnclave
}

// Decides whether request may start as asker's subagent, and how (this file's doc); depthMax 0 is the default.
func AdmitMcpSubagent(
	ctx context.Context,
	request *McpSubagentRequest,
	asker *McpSubagentAsker,
	models McpSubagentModels,
	depthMax int,
) (*McpSubagentStart, error) {
	if depthMax <= 0 {
		depthMax = DefaultHarnessSubagentDepthMax
	}
	if request.On == McpSubagentOnEnclave && request.Harness != "" && request.Harness != McpSubagentHarness {
		return nil, ErrMcpSubagentNotUr
	}
	if request.Task == "" || request.Model == "" {
		return nil, ErrMcpSubagentNoTask
	}
	if slices.Contains(asker.OfferedModels, request.Model) {
		return nil, ErrMcpSubagentAskerOffers
	}
	depth := asker.Depth + 1
	if depthMax < depth {
		return nil, fmt.Errorf("%w: %d", ErrMcpSubagentTooDeep, depthMax)
	}
	if err := models.Usable(ctx, request.Model, request.LimitedUse); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMcpSubagentModelUnusable, err)
	}
	start := &McpSubagentStart{
		Request: *request,
		Asker:   *asker,
		Tainted: true,
		Depth:   depth,
		Tier:    McpTierWrite,
	}
	start.Request.Harness = McpSubagentHarness
	if request.On != "" {
		start.Tier = McpTierOutward
		start.OutwardKind = McpSubagentOutwardKind
	}
	return start, nil
}

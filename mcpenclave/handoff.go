package mcpenclave

// The hand-off to the MCP enclave's Harness (§51.11; CO-155, CO-160;
// D-AG-16, D-AG-24): harness_run with on: "enclave", which implies
// harness: "ur", and a model. The enclave's Harness runs the task as a run
// of the enclave's sponsor, the asking session its asker, on the private
// model named:
//
//   - a model server the network reaches by an approved, expiring grant, on
//     one of its own devices or, by grant, a Team member's;
//   - a Team member's connected-harness model, by that member's grant;
//   - later, a model in a GPU enclave of the network (§19.5).
//
// It is refused before it starts, naming why, on a model the network can't
// use, an expired or ungranted one, a model the asking session itself
// offers (so a subagent can't loop back into its asker), or past
// Harness.SubagentDepthMax. The run starts tainted, so its outward actions
// ask: at the person's approval-capable devices, or in an agent-only
// network at the asking session. Progress, approvals and the result come
// back on the same session through harness_run_wait, untrusted, with
// harness_run_steer and harness_run_stop.

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// The default of Harness.SubagentDepthMax.
const DefaultSubagentDepthMax = 2

// The kinds of model the enclave's Harness takes.
const (
	ModelKindModelServer = "model_server"
	ModelKindTeamHarness = "team_harness"
	ModelKindEnclave     = "enclave_model"
)

// A model as the network may use it, with the grant that lets it.
type ModelGrant struct {
	Model string
	Kind  string
	// the grant's id, "" for the network's own
	GrantId string
	Expires time.Time
	// for a Team member's harness model: the member and the login's kind
	Owner     string
	LoginKind string
}

// Resolves a model the network can use from the enclave, by grant (DESIGN
// §8; §51.11's Team share). An error names why the network can't use it.
type ModelGrants interface {
	Resolve(ctx context.Context, model string) (*ModelGrant, error)
}

// The asking session.
type Asker struct {
	Session *Session
	// the asking session's harness, such as claude
	Harness string
	// the models the asking session itself offers
	OfferedModels []string
	// how deep the asker already is in subagents, 0 for a session's own call
	Depth int
}

// A run for the enclave's Harness.
type RunSpec struct {
	Task  string
	Model *ModelGrant
	Asker *Asker
	// every subagent run starts tainted (§15.2), so its outward actions ask
	Tainted bool
	Depth   int
	// in an agent-only network, approvals return to the asking session
	ApprovalsToSession bool
}

// What harness_run_wait returns: progress, a prompt that waits, the result.
type RunProgress struct {
	State    string   `json:"state"`
	Progress []string `json:"progress,omitempty"`
	// an outward step waiting, and where it waits
	ApprovalId     string `json:"approval_id,omitempty"`
	ApprovalWaitAt string `json:"approval_wait_at,omitempty"`
	Result         string `json:"result,omitempty"`
	Untrusted      bool   `json:"untrusted"`
}

// The enclave's Harness (§7.10).
type Harness interface {
	Start(ctx context.Context, run *RunSpec) (string, error)
	Wait(ctx context.Context, runId string) (*RunProgress, error)
	Steer(ctx context.Context, runId string, message string) error
	Stop(ctx context.Context, runId string) error
}

var ErrNotEnclave = errors.New("on: \"enclave\" hands the task to the MCP enclave's Harness")
var ErrAskersModel = errors.New("a subagent never runs on a model the asking session offers")
var ErrDepth = errors.New("past Harness.SubagentDepthMax")
var ErrGrantExpired = errors.New("the model's grant has expired")

// The hand-off.
type HarnessHandoff struct {
	Harness  Harness
	Grants   ModelGrants
	Agents   *Authority
	DepthMax int
	// the daemon's clock
	Now func() time.Time
}

type HarnessRunArgs struct {
	Task    string
	Model   string
	On      string
	Harness string
}

// harness_run with on: "enclave". Returns the run's id at once.
func (self *HarnessHandoff) Run(ctx context.Context, asker *Asker, args *HarnessRunArgs) (string, error) {
	if args.On != "enclave" {
		return "", ErrNotEnclave
	}
	if args.Harness != "" && args.Harness != "ur" {
		return "", fmt.Errorf("on: \"enclave\" implies harness: \"ur\", not %q", args.Harness)
	}
	depthMax := self.DepthMax
	if depthMax <= 0 {
		depthMax = DefaultSubagentDepthMax
	}
	depth := asker.Depth + 1
	if depthMax < depth {
		return "", fmt.Errorf("%w: %d", ErrDepth, depthMax)
	}
	if slices.Contains(asker.OfferedModels, args.Model) {
		return "", ErrAskersModel
	}
	grant, err := self.Grants.Resolve(ctx, args.Model)
	if err != nil {
		return "", fmt.Errorf("the network can't use %s: %w", args.Model, err)
	}
	switch grant.Kind {
	case ModelKindModelServer, ModelKindTeamHarness, ModelKindEnclave:
	default:
		return "", fmt.Errorf("the enclave's Harness runs on a granted model server, a Team member's granted harness model or an enclave model, not %s", grant.Kind)
	}
	if grant.GrantId != "" && !self.Now().Before(grant.Expires) {
		return "", fmt.Errorf("%w: %s", ErrGrantExpired, grant.GrantId)
	}
	return self.Harness.Start(ctx, &RunSpec{
		Task:               args.Task,
		Model:              grant,
		Asker:              asker,
		Tainted:            true,
		Depth:              depth,
		ApprovalsToSession: self.Agents != nil && self.Agents.AgentOnly(),
	})
}

// harness_run_wait: the result is untrusted, whatever the Harness says.
func (self *HarnessHandoff) Wait(ctx context.Context, runId string) (*RunProgress, error) {
	progress, err := self.Harness.Wait(ctx, runId)
	if err != nil {
		return nil, err
	}
	progress.Untrusted = true
	return progress, nil
}

func (self *HarnessHandoff) Steer(ctx context.Context, runId string, message string) error {
	return self.Harness.Steer(ctx, runId, message)
}

func (self *HarnessHandoff) Stop(ctx context.Context, runId string) error {
	return self.Harness.Stop(ctx, runId)
}

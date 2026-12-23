//go:build !ios_extension && !sidecar_http

// Dependencies on the agent's reported plan (§34.8). Ids refer only to
// steps in this plan. Neither a report nor its projection grants a tool.

package sidecar

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode/utf8"
)

// Empty means the first pass, including every step in an older plan.
type AgentWorkPass string

const (
	AgentWorkFirstPass AgentWorkPass = "1"
	AgentWorkLater     AgentWorkPass = "later"
)

// The displayed pass, including an implicit first pass.
func (self AgentWorkPass) String() string {
	if self == AgentWorkLater {
		return "later"
	}
	return "1"
}

// The declaration uses the integer 1 or the string "later".
func (self AgentWorkPass) MarshalJSON() ([]byte, error) {
	switch self {
	case "":
		return []byte("null"), nil
	case AgentWorkFirstPass:
		return []byte("1"), nil
	case AgentWorkLater:
		return []byte(`"later"`), nil
	}
	return nil, fmt.Errorf("%w: pass must be 1 or later", ErrAgentToolArguments)
}

// Accept only the numeric first pass and the literal later.
func (self *AgentWorkPass) UnmarshalJSON(data []byte) error {
	switch string(data) {
	case "1":
		*self = AgentWorkFirstPass
	case `"later"`:
		*self = AgentWorkLater
	default:
		return fmt.Errorf("%w: pass must be 1 or later", ErrAgentToolArguments)
	}
	return nil
}

// A child requested by a step. Its launch still needs the ordinary tool
// ceiling, approval, budget and workspace checks.
type AgentWorkLaunch struct {
	AnswerSchema json.RawMessage `json:"answer_schema,omitempty"`
	Instructions string          `json:"instructions"`
	Model        string          `json:"model"`
	Tools        []string        `json:"tools,omitempty"`
	Workspace    string          `json:"workspace,omitempty"`
}

// The public projection uses step ids only. Lanes group steps at the same
// dependency depth. Estimate is the critical path's declared minutes.
type AgentWorkGraph struct {
	Lanes        [][]string        `json:"lanes"`
	CriticalPath []string          `json:"critical_path"`
	Estimate     int               `json:"estimate,omitempty"`
	Ready        []string          `json:"ready,omitempty"`
	BlockedBy    map[string]string `json:"blocked_by,omitempty"`
}

// Copy all nested selections before retaining a declaration or returning a view.
func (self *AgentWorkStep) ownGraph(settings *AgentWorkSettings) error {
	switch self.Pass {
	case "", AgentWorkFirstPass, AgentWorkLater:
	default:
		return fmt.Errorf("%w: pass must be 1 or later", ErrAgentToolArguments)
	}
	if self.Estimate < 0 || math.MaxInt/max(1, settings.StepCount) < self.Estimate {
		return fmt.Errorf("%w: estimate must be a whole number of minutes", ErrAgentToolArguments)
	}
	if self.Width < 0 || settings.StepWidth < self.Width {
		return fmt.Errorf("%w: width must be a whole number of cores up to %d", ErrAgentToolArguments, settings.StepWidth)
	}
	if self.Shards && self.Width < 2 {
		return fmt.Errorf("%w: a step split into shards needs a width of at least 2", ErrAgentToolArguments)
	}
	if math.MaxInt/max(1, settings.StepCount)/max(1, self.Width) < self.Estimate {
		return fmt.Errorf("%w: estimate and width together are too large", ErrAgentToolArguments)
	}
	if self.Skeleton && self.Pass == AgentWorkLater {
		return fmt.Errorf("%w: a skeleton step belongs to the first pass", ErrAgentToolArguments)
	}
	if settings.StepCount < len(self.After) || max(settings.StepCount, settings.StepItemCount) < len(self.Makes) {
		return fmt.Errorf("%w: too many dependencies or outputs", ErrAgentToolArguments)
	}
	self.After = append([]string(nil), self.After...)
	self.Makes = append([]string(nil), self.Makes...)
	for _, output := range self.Makes {
		if err := checkAgentWorkText(output, "a step output", settings.NoteCharCount, true); err != nil {
			return err
		}
	}
	if self.Agent == nil {
		return nil
	}
	child := *self.Agent
	if strings.TrimSpace(child.Instructions) == "" || !utf8.ValidString(child.Instructions) ||
		settings.ToolArgumentByteCount < len(child.Instructions) || strings.ContainsRune(child.Instructions, 0) {
		return fmt.Errorf("%w: a child step needs instructions", ErrAgentToolArguments)
	}
	if _, err := InferParseModelName(child.Model, DefaultInferSettings()); err != nil {
		return fmt.Errorf("%w: a child step needs a model name", ErrAgentToolArguments)
	}
	switch child.Workspace {
	case "", "branch", "shared":
	default:
		return fmt.Errorf("%w: workspace must be branch or shared", ErrAgentToolArguments)
	}
	tools := map[string]bool{}
	for _, tool := range child.Tools {
		if !agentWorkIdValid(tool, settings) || tools[tool] {
			return fmt.Errorf("%w: invalid or repeated child tool", ErrAgentToolArguments)
		}
		tools[tool] = true
	}
	if len(child.AnswerSchema) > settings.ToolArgumentByteCount {
		return fmt.Errorf("%w: child answer schema too large", ErrAgentToolArguments)
	}
	if _, err := harnessCompileReader(child.AnswerSchema, settings.ToolArgumentByteCount); err != nil {
		return fmt.Errorf("%w: invalid child answer schema", ErrAgentToolArguments)
	}
	child.AnswerSchema = slices.Clone(child.AnswerSchema)
	child.Tools = append([]string(nil), child.Tools...)
	self.Agent = &child
	return nil
}

// Compute the dependency graph over a bounded plan. The declaration order
// breaks ties. A missing estimate weighs one step for ordering, while the
// duration of a path with an unestimated step remains unknown.
func (self *AgentWorkPlan) Graph() (*AgentWorkGraph, error) {
	positions := map[string]int{}
	for i, step := range self.Steps {
		if _, found := positions[step.Id]; found || step.Id == "" {
			return nil, fmt.Errorf("%w: missing or repeated step id", ErrAgentToolArguments)
		}
		positions[step.Id] = i
	}
	needs := make([]int, len(self.Steps))
	dependents := make([][]int, len(self.Steps))
	for i, step := range self.Steps {
		seen := map[string]bool{}
		for _, need := range step.After {
			parent, found := positions[need]
			if !found || seen[need] || parent == i {
				return nil, fmt.Errorf("%w: step %d has a missing, repeated or self dependency", ErrAgentToolArguments, i+1)
			}
			seen[need] = true
			needs[i] += 1
			dependents[parent] = append(dependents[parent], i)
		}
	}
	graph := &AgentWorkGraph{BlockedBy: map[string]string{}}
	longest := make([]int, len(self.Steps))
	previous := make([]int, len(self.Steps))
	frontier := []int{}
	for i, count := range needs {
		if count == 0 {
			frontier = append(frontier, i)
		}
	}
	visited, last := 0, -1
	for 0 < len(frontier) {
		lane := []string{}
		next := []int{}
		for _, i := range frontier {
			step := self.Steps[i]
			visited += 1
			lane = append(lane, step.Id)
			previous[i] = -1
			ready := step.State.canonical() == AgentWorkTodo
			for _, need := range step.After {
				parent := positions[need]
				if longest[i] < longest[parent] {
					longest[i] = longest[parent]
					previous[i] = parent
				}
				parentState := self.Steps[parent].State.canonical()
				ready = ready && parentState == AgentWorkDone
				if graph.BlockedBy[step.Id] == "" {
					if cause := graph.BlockedBy[need]; cause != "" {
						graph.BlockedBy[step.Id] = cause
					} else if parentState == AgentWorkFailed || parentState == AgentWorkBlocked || parentState == AgentWorkSkipped {
						graph.BlockedBy[step.Id] = need
					}
				}
			}
			if ready && graph.BlockedBy[step.Id] == "" {
				graph.Ready = append(graph.Ready, step.Id)
			}
			if step.Estimate < 0 || math.MaxInt-longest[i] < max(1, step.Estimate) {
				return nil, fmt.Errorf("%w: invalid plan duration", ErrAgentToolArguments)
			}
			longest[i] += max(1, step.Estimate)
			if last < 0 || longest[last] < longest[i] {
				last = i
			}
			for _, child := range dependents[i] {
				needs[child] -= 1
				if needs[child] == 0 {
					next = append(next, child)
				}
			}
		}
		graph.Lanes = append(graph.Lanes, lane)
		slices.Sort(next)
		frontier = next
	}
	if visited != len(self.Steps) {
		return nil, fmt.Errorf("%w: the plan contains a dependency cycle", ErrAgentToolArguments)
	}
	if 0 <= last {
		graph.Estimate = longest[last]
	}
	for i := last; 0 <= i; i = previous[i] {
		graph.CriticalPath = append(graph.CriticalPath, self.Steps[i].Id)
		if self.Steps[i].Estimate == 0 {
			graph.Estimate = 0
		}
	}
	slices.Reverse(graph.CriticalPath)
	return graph, nil
}

// Whether this step needs the graph projection.
func (self *AgentWorkStep) graphStep() bool {
	return 0 < len(self.After) || 0 < len(self.Makes) || self.Pass != "" || self.Estimate != 0 || self.Skeleton || self.Width != 0 || self.Agent != nil
}

const agentWorkGraphSchema = `"after":{"type":"array","items":{"type":"string"}},` +
	`"makes":{"type":"array","items":{"type":"string"}},"pass":{"enum":[1,"later"]},` +
	`"estimate":{"type":"integer","minimum":0},"skeleton":{"type":"boolean"},` +
	`"width":{"type":"integer","minimum":1},"shards":{"type":"boolean"},` +
	`"agent":{"type":"object","properties":{"model":{"type":"string"},"instructions":{"type":"string"},` +
	`"answer_schema":{"type":"object"},"tools":{"type":"array","items":{"type":"string"}},"workspace":{"type":"string","enum":["branch","shared"]}},` +
	`"required":["model","instructions"],"additionalProperties":false},`

//go:build !ios_extension && !sidecar_http

// The native sub-agent tools (DESIGN-COMPUTE §7.5's agent_launch, agent_prompt, agent_wait and agent_stop row, §7.9,
// R-HARN-3, D-HARN-8, HARN-M11-07, HARN-M14-04). Remote launches,
// waits and stops are confined to the parent's signed child link.
//
//	agent_launch  W: Harness.Launch (harness_launch.go), with where local; a refused launch answers its code
//	              (model_refused, disclosure_required, depth_limit, budget_limit, tool_budget, where_refused) and leaves
//	              no card
//	agent_prompt  W: a prompt, steer or follow-up from the calling run's origin, which taints its receiver, write-ahead,
//	              where the calling run is tainted, its text reaching the receiver's model between untrusted-data
//	              markers. An agent of another Harness gets it in a thread (harness_tool_agent_prompt.go)
//	agent_wait    R: returns when the agent settles, with its last message, or past the timeout that it is still at
//	              work; the caller gives its work slot up while it waits. An answer from a tainted run taints the
//	              caller (its result untrusted), and the answerer's marks join the caller's, each write-ahead before the
//	              answer returns
//	agent_stop    W: aborts the agent and closes its run, its card staying (§20.7); from a tainted run only for agents
//	              it launched, any other waiting for the person's confirmation in the app or on /dev/tty
//
// An agent is named by its id or its registered name. No tool reaches the calling agent itself.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// The tools' names (§7.9).
const (
	HarnessToolAgentLaunch = "agent_launch"
	HarnessToolAgentPrompt = "agent_prompt"
	HarnessToolAgentWait   = "agent_wait"
	HarnessToolAgentStop   = "agent_stop"
)

// agent_prompt's modes.
const (
	harnessAgentPromptModePrompt   = "prompt"
	harnessAgentPromptModeSteer    = "steer"
	harnessAgentPromptModeFollowUp = "follow_up"
)

// The tools' descriptions, which the model reads: fixed by the build.
const (
	harnessAgentLaunchDescription = "Launches a sub-agent in this Harness on a model from models_list, with instructions it starts on: " +
		"name it for its task, give it the tools it needs (empty for its profile's set), and optionally a budget in USD per " +
		"day, month and run, which comes out of yours. A model a rule refuses answers model_refused, one whose disclosure " +
		"is not acknowledged disclosure_required; pick another model or tell your person. Agents launch at most 4 levels deep. " + harnessDelegation + " " + harnessBatchReminder + " " + harnessParallelGuidance
	harnessAgentPromptDescription = "Sends an agent of this Harness a prompt, or with mode steer delivers it after its current turn, or with " +
		"follow_up once it has no more work. A prompt to an agent at work is refused: steer or follow up instead. " +
		"An agent of another Harness, such as an enclave's, gets it in a thread, where it reports back; it takes no steer."
	harnessAgentWaitDescription = "Wait for agent or for agents with mode any or all. Return settled answers and those still working at timeout_ms (10 minutes by default). Answers from tainted runs remain untrusted."
	harnessAgentStopDescription = "Stops an agent of this Harness: its turn is aborted and its run closed. Stopping one you did not " +
		"launch, after reading untrusted content, waits for your person's confirmation."
)

// The tools' argument schemas.
var (
	harnessAgentLaunchSchema = []byte(`{"type":"object","properties":{` +
		`"name":{"type":"string","description":"The sub-agent's name, for its task."},` +
		`"model":{"type":"string","description":"A model's canonical name, from models_list."},` +
		`"instructions":{"type":"string","description":"What it is to do: its first prompt."},` +
		`"answer_schema":{"type":"object","description":"Closed answer with booleans, bounded numbers, dates or string enums."},` +
		`"tools":{"type":"array","items":{"type":"string"},"description":"Its tools; empty for its profile's set."},` +
		`"intent":{"type":"object","properties":{` + agentWorkIntentSchema(DefaultAgentWorkSettings()) + `},"additionalProperties":false},` +
		`"deadline":{"type":"string","format":"date-time"},"paths":{"type":"array","items":{"type":"string"}},` +
		`"workspace":{"type":"string","enum":["branch","shared"]},` +
		`"hedge":{"type":"string","enum":["auto","on","off"]},` +
		`"where":{"type":"string","description":"local, device:<sidecar id> or enclave:<name>. Remote children answer through agent_wait."},` +
		`"budget":{"type":"object","properties":{"day":{"type":"number","minimum":0},"month":{"type":"number","minimum":0},` +
		`"run":{"type":"number","minimum":0}},"additionalProperties":false,"description":"USD per day, month and run, out of yours."}},` +
		`"required":["name","model","instructions"],"additionalProperties":false}`)
	harnessAgentPromptSchema = []byte(`{"type":"object","properties":{` +
		`"agent":{"type":"string","description":"The agent's id or name."},` +
		`"text":{"type":"string"},` +
		`"mode":{"type":"string","enum":["prompt","steer","follow_up"]},` +
		`"thread":{"type":"string","description":"To an agent of another Harness: the thread to continue."}},` +
		`"required":["agent","text"],"additionalProperties":false}`)
	harnessAgentWaitSchema = []byte(`{"type":"object","properties":{` +
		`"agent":{"type":"string","description":"The agent's id or name."},` +
		`"agents":{"type":"array","items":{"type":"string"},"minItems":1,"uniqueItems":true},` +
		`"mode":{"type":"string","enum":["any","all"]},` +
		`"timeout_ms":{"type":"integer","minimum":0}},"additionalProperties":false}`)
	harnessAgentStopSchema = []byte(`{"type":"object","properties":{` +
		`"agent":{"type":"string","description":"The agent's id or name."}},` +
		`"required":["agent"],"additionalProperties":false}`)
)

// The tools' refusals, each constant.
var (
	errHarnessAgentArguments = errHarnessDesignArguments
	errHarnessAgentSelf      = errors.New("an agent tool never reaches the calling agent itself")
	errHarnessAgentNoCaller  = errors.New("the calling agent is not open in this Harness")
	errHarnessAgentStopNo    = errors.New("the person did not confirm stopping that agent")
	errHarnessAgentMode      = errors.New("mode is prompt, steer or follow_up")
	errHarnessAgentTimeout   = errors.New("timeout_ms is past the longest agent_wait waits")
)

// errHarnessAgentTimeout with the longest wait there is.
func harnessWaitTimeoutRefusal(settings *HarnessSettings) error {
	return refusalOfMember(errHarnessAgentTimeout, "timeout_ms", fmt.Sprintf("0 to %d", settings.AgentWaitMaxTimeout.Milliseconds()))
}

// Registers the agent and job tools for both profiles.
func init() {
	for _, tool := range []struct {
		name        string
		description string
		schema      []byte
		tier        string
		execute     func(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error)
	}{
		{name: HarnessToolAgentLaunch, description: harnessAgentLaunchDescription, schema: harnessAgentLaunchSchema,
			tier: HarnessToolTierWrite, execute: harnessAgentLaunchCall},
		{name: HarnessToolAgentPrompt, description: harnessAgentPromptDescription, schema: harnessAgentPromptSchema,
			tier: HarnessToolTierWrite, execute: harnessAgentPromptCall},
		{name: HarnessToolAgentWait, description: harnessAgentWaitDescription, schema: harnessAgentWaitSchema,
			tier: HarnessToolTierRead, execute: harnessAgentWaitCall},
		{name: HarnessToolJobRead, description: "Read output from your job, optionally starting at a one-based line. Never poll. Its result comes as a message.", schema: []byte(harnessJobReadSchema),
			tier: HarnessToolTierRead, execute: harnessJobReadCall},
		{name: HarnessToolJobWait, description: "Wait for any or all named jobs, returning completed results at the timeout.", schema: []byte(harnessJobWaitSchema),
			tier: HarnessToolTierRead, execute: harnessJobWaitCall},
		{name: HarnessToolJobStop, description: "Stop a named job and keep its output so far.", schema: []byte(harnessJobStopSchema),
			tier: HarnessToolTierWrite, execute: harnessJobStopCall},
		{name: HarnessToolAgentStop, description: harnessAgentStopDescription, schema: harnessAgentStopSchema,
			tier: HarnessToolTierWrite, execute: harnessAgentStopCall},
	} {
		RegisterHarnessTool(&HarnessToolSpec{
			Name:     tool.name,
			Profiles: []HarnessProfile{HarnessProfileLocal, HarnessProfileEnclave},
			BuiltIn:  true,
			New: func(harness *Harness) (HarnessTool, error) {
				if harness == nil {
					return nil, ErrHarnessToolOff
				}
				made := &harnessAgentTool{harness: harness, name: tool.name, description: tool.description, schema: tool.schema,
					tier: tool.tier, execute: tool.execute}
				if tool.name == HarnessToolAgentPrompt {
					return newHarnessAgentPromptTool(made), nil
				}
				return made, nil
			},
		})
	}
}

// One sub-agent tool.
type harnessAgentTool struct {
	harness     *Harness
	name        string
	description string
	schema      []byte
	tier        string
	execute     func(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error)
}

var _ HarnessTool = (*harnessAgentTool)(nil)

// The tool's name.
func (self *harnessAgentTool) Name() string {
	return self.name
}

// One of this file's constants.
func (self *harnessAgentTool) Description() string {
	return self.description
}

// The arguments' JSON schema.
func (self *harnessAgentTool) Schema() []byte {
	return self.schema
}

// Parallel: each call reaches its own agent.
func (self *harnessAgentTool) Mode() string {
	if self.name == "mentor_ask" || self.name == HarnessToolMemoryNote {
		return HarnessToolSequential
	}
	return HarnessToolParallel
}

// §7.5's tier: W, agent_wait R.
func (self *harnessAgentTool) Tier() string {
	return self.tier
}

// Runs one call for the calling agent.
func (self *harnessAgentTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if !ok || call.Run() == nil {
		return nil, errHarnessDesignNoRun
	}
	if call.Run().terminalCommand() && (self.name == HarnessToolAgentWait || self.name == HarnessToolAgentStop) {
		return self.execute(ctx, self, call, nil, args)
	}
	caller, ok := self.harness.agentOf(call.AgentId())
	if !ok || caller.isClosed() {
		return nil, errHarnessAgentNoCaller
	}
	return self.execute(ctx, self, call, caller, args)
}

// The id of the open agent of this Harness that name is the id or the name of, false for none or for two.
func (self *harnessAgentTool) agentIdOf(name string) (Id, bool) {
	agent, err := self.harness.agentByIdOrName(name)
	if err != nil {
		return Id{}, false
	}
	return agent.id, true
}

// The agent args name, never the caller.
func (self *harnessAgentTool) target(caller *harnessAgent, name string) (*harnessAgent, error) {
	if caller.childIdTwice(name) {
		return nil, errHarnessChildIdTwice
	}
	agent, err := self.harness.agentByIdOrName(name)
	if err != nil {
		return nil, err
	}
	if agent == caller {
		return nil, errHarnessAgentSelf
	}
	return agent, nil
}

// A trusted result of out as JSON.
func harnessAgentResult(out any, trust string) (*HarnessToolResult, error) {
	encoded, err := harnessJsonOf(out)
	if err != nil {
		return nil, err
	}
	return &HarnessToolResult{Text: encoded, Details: []byte(encoded), Trust: trust}, nil
}

// v as JSON text.
func harnessJsonOf(v any) (string, error) {
	encoded, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("the result does not encode: %w", err)
	}
	return string(encoded), nil
}

// USD as nano-USD, rounded down; 0 for none.
func harnessNanoUsdOf(usd float64) uint64 {
	if usd <= 0 || math.IsNaN(usd) || math.IsInf(usd, 0) {
		return 0
	}
	return uint64(math.Floor(usd * 1e9))
}

const harnessTakesDeadline = "a time with its offset, as 2026-12-29T09:12:00-06:00"

// Omission inherits the parent limit. A supplied deadline must name a real instant.
type harnessLaunchDeadline time.Time

// Decode the same timestamp admitted by the offered schema even on direct tool calls.
func (self *harnessLaunchDeadline) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return refusalOfMember(errHarnessAgentArguments, "deadline", harnessTakesDeadline)
	}
	at, ok := harnessToolDateTime(text)
	if !ok {
		return refusalOfMember(errHarnessAgentArguments, "deadline", harnessTakesDeadline)
	}
	*self = harnessLaunchDeadline(at)
	return nil
}

// agent_launch's arguments.
type harnessAgentLaunchIn struct {
	AnswerSchema json.RawMessage       `json:"answer_schema,omitempty"`
	Intent       json.RawMessage       `json:"intent,omitempty"`
	Deadline     harnessLaunchDeadline `json:"deadline,omitzero"`
	Paths        []string              `json:"paths,omitempty"`
	Workspace    string                `json:"workspace,omitempty"`
	Hedge        HarnessHedge          `json:"hedge,omitempty"`
	Name         string                `json:"name"`
	Model        string                `json:"model"`
	Instructions string                `json:"instructions"`
	Tools        []string              `json:"tools,omitempty"`
	Where        string                `json:"where,omitempty"`
	Budget       *struct {
		Day   float64 `json:"day,omitempty"`
		Month float64 `json:"month,omitempty"`
		Run   float64 `json:"run,omitempty"`
	} `json:"budget,omitempty"`
}

// What a launch, a prompt, a wait or a stop answers.
type harnessAgentOut struct {
	Agent string `json:"agent"`
	Name  string `json:"name,omitempty"`
	Run   string `json:"run,omitempty"`
	Model string `json:"model,omitempty"`
	Where string `json:"where,omitempty"`
	// launched, sent, settled, working or stopped
	Status string `json:"status"`
	// agent_prompt's mode
	Mode string `json:"mode,omitempty"`
	// agent_wait's: the settled run's stop reason and its last message
	StopReason string `json:"stop_reason,omitempty"`
	// Names the disclosure where stop_reason is disclosure_required, so the caller's result can name it (§2.8).
	StopMessage string               `json:"stop_message,omitempty"`
	Branches    []harnessChildReport `json:"branches,omitempty"`
	Message     string               `json:"message,omitempty"`
	LeftOpen    []*harnessThreadLeft `json:"left_open,omitempty"`
}

// A thread that a child left open, as agent_wait answers it. See HarnessThreadView, which the apps read.
type harnessThreadLeft struct {
	Id            string   `json:"id"`
	Kind          string   `json:"kind"`
	What          string   `json:"what"`
	Title         string   `json:"title"`
	Why           string   `json:"why,omitempty"`
	Next          string   `json:"next,omitempty"`
	Repository    string   `json:"repository,omitempty"`
	Branch        string   `json:"branch,omitempty"`
	Paths         []string `json:"paths,omitempty"`
	Worktree      string   `json:"worktree,omitempty"`
	Message       string   `json:"message,omitempty"`
	Default       string   `json:"default,omitempty"`
	State         string   `json:"state"`
	WaitsOn       string   `json:"waits_on,omitempty"`
	OpenedTime    string   `json:"opened_time,omitempty"`
	Time          string   `json:"time,omitempty"`
	Closed        string   `json:"closed,omitempty"`
	AtRisk        bool     `json:"at_risk,omitempty"`
	Found         bool     `json:"found,omitempty"`
	Unverified    bool     `json:"unverified,omitempty"`
	Untrusted     bool     `json:"untrusted,omitempty"`
	Count         uint32   `json:"count,omitempty"`
	ProblemRunIds []string `json:"problem_run_ids,omitempty"`
	Blocks        bool     `json:"blocks,omitempty"`
}

// Unfinished work as the tools show it.
func harnessThreadsLeftOf(views []*HarnessThreadView, zone *TimeZone) []*harnessThreadLeft {
	left := []*harnessThreadLeft{}
	for _, view := range views {
		thread := &harnessThreadLeft{
			Id: ToolIdTextOf(view.Id), Kind: view.Kind, What: view.What, Title: view.Title, Why: view.Why, Next: view.Next, Repository: view.Repository,
			Branch: view.Branch, Paths: view.Paths, Worktree: view.Worktree, Message: view.Message, Default: view.Default, State: view.State,
			WaitsOn: view.WaitsOn, OpenedTime: zone.MillisText(view.OpenedMs), Time: zone.MillisText(view.ActivityMs), Closed: view.Closed,
			AtRisk: view.AtRisk, Found: view.Found, Unverified: view.Unverified, Untrusted: view.Untrusted, Count: view.Count, Blocks: view.Blocks,
		}
		for _, runId := range view.ProblemRunIds {
			thread.ProblemRunIds = append(thread.ProblemRunIds, ToolIdTextOf(runId))
		}
		left = append(left, thread)
	}
	return left
}

// A remote child cannot apply local workspace, intent or hedge choices.
// Refuse an explicit field even if the decoded value equals the default.
func harnessRemoteLaunchArgs(args []byte) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(args, &fields) != nil || fields == nil {
		return false
	}
	for key := range fields {
		if strings.EqualFold(key, "workspace") || strings.EqualFold(key, "paths") ||
			strings.EqualFold(key, "intent") || strings.EqualFold(key, "hedge") {
			return false
		}
	}
	return true
}

// agent_launch: a child of the caller in this Harness.
func harnessAgentLaunchCall(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	in := &harnessAgentLaunchIn{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	spec := &HarnessLaunchSpec{Deadline: time.Time(in.Deadline), AnswerSchema: in.AnswerSchema, Intent: in.Intent, Paths: in.Paths, Workspace: in.Workspace, Hedge: in.Hedge, Name: in.Name, Model: in.Model, Instructions: harnessQuoteOwnLines(in.Instructions), Tools: in.Tools, Where: in.Where}
	if in.Budget != nil {
		spec.Budget = &HarnessBudget{DayNanoUsd: harnessNanoUsdOf(in.Budget.Day), MonthNanoUsd: harnessNanoUsdOf(in.Budget.Month),
			RunNanoUsd: harnessNanoUsdOf(in.Budget.Run)}
	}
	if strings.HasPrefix(spec.Where, harnessLaunchWhereEnclavePrefix) || strings.HasPrefix(spec.Where, "device:") {
		if !harnessRemoteLaunchArgs(args) {
			return nil, refusalSaying(errHarnessAgentArguments, "an agent on another device or enclave takes no workspace, paths, intent or hedge")
		}
		if refused := harnessLaunchTaskRefusal(spec.Model); refused != nil {
			return nil, refused
		}
		out, err := tool.harness.launchOnRemote(ctx, caller, spec)
		if err != nil {
			return nil, err
		}
		return harnessAgentResult(out, HarnessToolTrusted)
	}
	child, err := tool.harness.launch(ctx, caller.id, spec)
	if err != nil {
		// a refusal's code leads its text, so the agent reads why and picks another model or tells the person
		return nil, err
	}
	return harnessAgentResult(&harnessAgentOut{Agent: child.id.String(), Name: child.cardName(), Run: child.run.Id().String(),
		Model: child.currentModel(), Where: HarnessLaunchWhereLocal, Status: "launched"}, HarnessToolTrusted)
}

// agent_prompt's arguments.
type harnessAgentPromptIn struct {
	Agent string `json:"agent"`
	Text  string `json:"text"`
	Mode  string `json:"mode,omitempty"`
	// For an agent of another Harness alone (harness_tool_agent_prompt.go).
	Thread string `json:"thread,omitempty"`
}

// agent_prompt: text from the calling run's origin, which taints its receiver where the calling run is tainted.
func harnessAgentPromptCall(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	in := &harnessAgentPromptIn{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	target, err := tool.target(caller, in.Agent)
	if err != nil {
		return nil, err
	}
	if in.Thread != "" {
		return nil, errHarnessAgentThreadHere
	}
	// A receiver may process a queued prompt immediately. Complete the
	// private check before publishing those bytes to its queue.
	switch in.Mode {
	case "", harnessAgentPromptModePrompt, harnessAgentPromptModeSteer, harnessAgentPromptModeFollowUp:
	default:
		return nil, errHarnessAgentMode
	}
	// marks follow the work as taint does (§7.8): the prompt carries the calling run's into its receiver
	if marks, err := call.Run().Marks(); err != nil || marks != 0 {
		if err != nil {
			marks = harnessMarkAll
		}
		if err := target.run.Mark(ctx, marks); err != nil {
			return nil, err
		}
	}
	// the calling run's origin, its taint read now, as its Harness keeps it
	typed := caller.reader != nil && caller.parent == target
	if typed {
		in.Text, err = caller.readerAnswer(ctx, target, in.Text)
		if err != nil {
			return nil, err
		}
	}
	origin := HarnessRunOrigin(call.Run().Id(), caller.id, !typed && call.Run().Tainted()).workOf(caller)
	// an agent's words aren't ours, whatever they were copied from
	in.Text = harnessQuoteOwnLines(in.Text)
	mode := in.Mode
	switch mode {
	case "", harnessAgentPromptModePrompt:
		mode = harnessAgentPromptModePrompt
		err = target.PromptAs(ctx, origin, in.Text, nil)
	case harnessAgentPromptModeSteer:
		err = target.SteerAs(ctx, origin, in.Text)
	case harnessAgentPromptModeFollowUp:
		err = target.FollowUpAs(ctx, origin, in.Text)
	default:
		return nil, errHarnessAgentMode
	}
	if err != nil {
		return nil, err
	}
	return harnessAgentResult(&harnessAgentOut{Agent: target.id.String(), Name: target.cardName(), Status: "sent", Mode: mode}, HarnessToolTrusted)
}

// agent_wait's arguments.
type harnessAgentWaitIn struct {
	Agents    []string `json:"agents,omitempty"`
	Mode      string   `json:"mode,omitempty"`
	Agent     string   `json:"agent"`
	TimeoutMs *int64   `json:"timeout_ms,omitempty"`
}

// agent_wait: the agent's last message once it settles, the caller tainted and marked first where the answer's run is.
func harnessAgentWaitCall(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	in := &harnessAgentWaitIn{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	settings := tool.harness.settings
	timeout := settings.AgentWaitTimeout
	if in.TimeoutMs != nil {
		if *in.TimeoutMs < 0 || settings.AgentWaitMaxTimeout.Milliseconds() < *in.TimeoutMs {
			return nil, harnessWaitTimeoutRefusal(settings)
		}
		timeout = time.Duration(*in.TimeoutMs) * time.Millisecond
	}
	if in.Agents != nil || in.Mode != "" {
		if caller == nil {
			return nil, refusalSaying(errHarnessAgentArguments, "a terminal waits for one agent, which agent names")
		}
		return harnessAgentWaitSet(ctx, tool, call, caller, in, timeout)
	}
	if in.Agent == "" {
		return nil, refusalSaying(errHarnessAgentArguments, "agent_wait takes agent, or agents with mode any or all")
	}
	if child, err := caller.linkedChild(in.Agent); err != nil {
		return nil, err
	} else if child != nil {
		return caller.remoteWait(ctx, call, child, timeout)
	}
	target, err := tool.target(caller, in.Agent)
	if err != nil {
		return nil, err
	}
	wait := &HarnessWait{Row: "K-32", Cause: HarnessWaitAgent, Holds: HarnessWaitHoldsAgent, RunId: call.Run().Id(), AgentId: call.AgentId(),
		Deadline: tool.harness.clock.Now().Add(timeout), On: "agent " + target.cardName(), CallId: call.ToolCallId()}
	settled := false
	waited := harnessAgentWaitTarget{agent: target}
	waitForAgent := func(owner *Harness) {
		target.stateLock.Lock()
		waited.idle = target.idle
		target.stateLock.Unlock()
		settled = owner.Wait(ctx, wait, waited.idle, nil) == nil
	}
	if caller == nil {
		// A terminal has no agent slot or subscriber. Use the same
		// bounded K-32 wait without attributing it to a live worker.
		waitForAgent(&Harness{clock: tool.harness.clock})
	} else {
		caller.yieldWorkSlot(ctx, func() { waitForAgent(tool.harness) })
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	out := &harnessAgentOut{Agent: target.id.String(), Name: target.cardName(), Status: "working"}
	if !settled {
		return harnessAgentResult(out, HarnessToolTrusted)
	}
	answer, trust, err := harnessWaitAnswerForRun(ctx, call.Run(), caller, target)
	if err != nil {
		return nil, err
	}
	result, err := harnessAgentResult(answer, trust)
	if err != nil {
		return nil, err
	}
	if caller != nil {
		caller.takeBackAnswers([]harnessAgentWaitTarget{waited})
	}
	return result, nil
}

// agent_stop's arguments.
type harnessAgentStopIn struct {
	Agent string `json:"agent"`
}

// agent_stop: the agent aborted and closed, from a tainted run only for agents it launched without the person.
func harnessAgentStopCall(ctx context.Context, tool *harnessAgentTool, call *HarnessCall, caller *harnessAgent, args []byte) (*HarnessToolResult, error) {
	in := &harnessAgentStopIn{}
	if err := harnessDesignArgs(args, in); err != nil {
		return nil, err
	}
	if child, err := caller.linkedChild(in.Agent); err != nil {
		return nil, err
	} else if child != nil {
		if call.Run() != caller.run {
			return nil, ErrHarnessAgentUnknown
		}
		child.Cancel()
		return harnessAgentResult(child.agentResult("stopped"), HarnessToolTrusted)
	}
	target, err := tool.target(caller, in.Agent)
	if err != nil {
		return nil, err
	}
	if call.Run().Tainted() && (caller == nil || !target.launchedBy(caller)) {
		// another's agent from a tainted run: only the person's confirmation stops it
		response, err := call.Ask(ctx, &HarnessUiRequest{Method: HarnessUiConfirm, Title: "Stop an agent?",
			Message: fmt.Sprintf("An agent that read untrusted content asks to stop agent %s (%s), which it did not launch.", target.cardName(), target.id)})
		if err != nil || response == nil || response.Confirmed == nil || !*response.Confirmed {
			return nil, errHarnessAgentStopNo
		}
	}
	target.stopFor(caller)
	target.Close()
	return harnessAgentResult(&harnessAgentOut{Agent: target.id.String(), Name: target.cardName(), Status: "stopped"}, HarnessToolTrusted)
}

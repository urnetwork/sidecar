//go:build !ios_extension && !sidecar_http

// agent_prompt to an agent of another Harness of the member's, an enclave's among them (DESIGN-COMPUTE §7.10's
// agent_prompt row, §20.7's managed work row; ENC-2). An agent of this Harness takes its prompt directly
// (harness_tool_agents.go); any other gets a message in a thread of its inbox. Where a person started the calling run and
// it is untainted, or where the person approved the message on its card, it starts a turn of that agent
// (agentsPlace.personsPrompt, agents_prompt_approved.go), within the wake limits; any other waits for its next turn.
//
//	thread    the one named, else the caller's open thread with that agent, else a new one
//	reply_to  the person's me where a person started the calling run, so the report goes to them on every device and
//	          does not wake the caller
//	taint     the calling run's, read at the write. Into an enclave that reaches out it is kind 24 from a tainted run,
//	          filed for agent_prompt as agent_send files its own
//	answer    what the prompt came to, as far as the agent's status shows it within SkillSettings.PromptStartTimeout: it
//	          started, is at work and reads it, or waits for its next turn, with the reason. The caller is told where the
//	          report goes only where something runs
//	mode      prompt and follow_up, which a thread carries alike. Only a management link steers a turn at work, and a run
//	          has none, so steer is refused

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

var (
	errHarnessAgentSteerElsewhere = errors.New("an agent of another Harness cannot be steered from a run: use mode follow_up, which it reads after its current turn")
	errHarnessAgentThreadHere     = errors.New("thread is for an agent of another Harness: one of this Harness takes its prompts in its own session")
)

// agent_prompt, for an agent of this Harness or of another of the member's.
type harnessAgentPromptTool struct {
	*harnessAgentTool
	// The agents tools' half, nil where this Harness has no agents client.
	elsewhere *harnessAgentsTool
}

var _ HarnessTool = (*harnessAgentPromptTool)(nil)
var _ HarnessRunTier = (*harnessAgentPromptTool)(nil)
var _ HarnessOutwardTool = (*harnessAgentPromptTool)(nil)

// The tool for this run's own agents and, where the Harness has the agents' messages, for agents elsewhere too.
func newHarnessAgentPromptTool(tool *harnessAgentTool) *harnessAgentPromptTool {
	self := &harnessAgentPromptTool{harnessAgentTool: tool}
	skill, ok := tool.harness.skill.(*AgentsHarnessSkill)
	if !ok || skill == nil || skill.tools == nil {
		return self
	}
	self.elsewhere = &harnessAgentsTool{
		spec:  &AgentToolSpec{Name: tool.name, Description: tool.description, Schema: tool.schema, Tier: tool.tier},
		tools: skill.tools, skill: skill, network: tool.harness.network, wakes: newHarnessImportWakes(tool.harness),
		forPerson: tool.harness.personStarted,
	}
	return self
}

// Whether the call's agent is to be found outside this Harness.
func (self *harnessAgentPromptTool) leaves(args []byte) bool {
	in := &harnessAgentPromptIn{}
	if self.elsewhere == nil || json.Unmarshal(args, in) != nil {
		return false
	}
	_, err := self.harness.agentByIdOrName(in.Agent)
	// two agents of that name here are an error that wraps this one
	return err == ErrHarnessAgentUnknown
}

// See HarnessRunTier.
func (self *harnessAgentPromptTool) RunTier(call *HarnessCall, args []byte) string {
	if !self.leaves(args) {
		return self.Tier()
	}
	return self.elsewhere.RunTier(call, args)
}

// See HarnessOutwardTool.
func (self *harnessAgentPromptTool) Outward(ctx context.Context, call *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) {
	if self.elsewhere == nil {
		return nil, fmt.Errorf("%w: %s", ErrHarnessToolUngated, self.name)
	}
	return self.elsewhere.Outward(ctx, call, args)
}

// Runs the call. One whose use the gate already spent went to an agent elsewhere, whoever has its name by now.
func (self *harnessAgentPromptTool) Execute(ctx context.Context, callId string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
	call, ok := HarnessCallFromContext(ctx)
	if self.elsewhere != nil && ok && call.Outcome() != nil || self.leaves(args) {
		result, err := self.elsewhere.Execute(ctx, callId, args, update)
		if errors.Is(err, ErrAgentCardAbsent) {
			return nil, ErrHarnessAgentUnknown
		}
		return result, err
	}
	return self.harnessAgentTool.Execute(ctx, callId, args, update)
}

// Whether the call's run is one a person started, at its agent or at the one that first launched it.
func (self *Harness) personStarted(call *HarnessCall) bool {
	agent, ok := self.agentOf(call.AgentId())
	for ok && agent != nil {
		if agent.parent == nil {
			break
		}
		agent = agent.parent
	}
	if !ok || agent == nil {
		return false
	}
	agent.stateLock.Lock()
	defer agent.stateLock.Unlock()
	return len(agent.personMessages) != 0
}

// agent_prompt's arguments resolved to the message an agent elsewhere gets.
func (self *AgentsTools) resolvePrompt(ctx context.Context, caller *AgentsToolCaller, args *harnessAgentPromptIn) (*agentsToolSend, error) {
	switch args.Mode {
	case "", harnessAgentPromptModePrompt, harnessAgentPromptModeFollowUp:
	case harnessAgentPromptModeSteer:
		return nil, errHarnessAgentSteerElsewhere
	default:
		return nil, errHarnessAgentMode
	}
	if args.Agent == "" || args.Text == "" {
		return nil, fmt.Errorf("%w: agent_prompt takes an agent and a text", ErrAgentToolArguments)
	}
	client, err := self.client()
	if err != nil {
		return nil, err
	}
	name, err := ParseAgentName(args.Agent, client.settings)
	if err != nil {
		return nil, ErrHarnessAgentUnknown
	}
	view, err := client.Card(ctx, name)
	if err != nil {
		return nil, err
	}
	if view.Card.Person() {
		return nil, fmt.Errorf("%w: %s is a person: use agent_send", ErrAgentToolArguments, name)
	}
	send := &AgentSendToolArgs{To: args.Agent, Body: args.Text, Thread: args.Thread}
	if send.Thread == "" {
		from, err := self.agent(ctx, client, caller)
		if err != nil {
			return nil, err
		}
		if send.Thread, err = client.openThreadWith(ctx, from, view.Card); err != nil {
			return nil, err
		}
	}
	resolved, err := self.resolveSend(ctx, caller, send)
	if err != nil {
		return nil, err
	}
	resolved.tool = caller.tool(HarnessToolAgentPrompt)
	if caller.forPerson {
		if me := agentsMemberAddress(ctx, client, agentsPersonName(ctx, client)); me != nil && me.RepoId != (Id{}) {
			resolved.send.ReplyTo = me
		}
	}
	return resolved, nil
}

// The newest thread that from opened with card's agent and nobody closed, in that agent's own repo; empty for none.
func (self *AgentsClient) openThreadWith(ctx context.Context, from AgentName, card *AgentCard) (string, error) {
	place, err := self.placeWithRepo()
	if err != nil {
		return "", err
	}
	if card.AgentRepo == (Id{}) || !place.authority.MemberAgentRepo(place.memberId, card.AgentRepo) {
		return "", nil
	}
	var newest *AgentThreadRead
	judge := self.threadJudge(ctx, place, self.cardReader(ctx, place))
	err = self.eachThread(ctx, place, judge, []Id{card.AgentRepo}, nil, func(thread *AgentThreadRead) {
		if thread.Closed || len(thread.Messages) == 0 {
			return
		}
		sender := thread.Messages[0].Trust.Sender
		if sender.MemberId != place.memberId || sender.Name != from {
			return
		}
		if newest == nil || newest.Messages[0].Time.Before(thread.Messages[0].Time) {
			newest = thread
		}
	})
	if err != nil || newest == nil {
		return "", err
	}
	return newest.Thread.String(), nil
}

// agent_prompt to an agent elsewhere.
func (self *AgentsTools) promptElsewhere(ctx context.Context, caller *AgentsToolCaller, args *harnessAgentPromptIn) (*AgentsToolAnswer, error) {
	resolved, err := self.resolvePrompt(ctx, caller, args)
	if err != nil {
		return nil, err
	}
	sent, err := self.deliverSend(ctx, caller, resolved)
	if err != nil {
		return nil, err
	}
	return self.shown(ctx, self.promptAnswer(ctx, caller, sent, false)), nil
}

// What a prompt to an agent elsewhere answers the caller: what became of it there (see the file header's answer row).
// automatic says that the automatic check answered its approval, and not the person.
func (self *AgentsTools) promptAnswer(ctx context.Context, caller *AgentsToolCaller, sent *AgentSendResult, automatic bool) *AgentsToolAnswer {
	met, says := *sent, ""
	client, err := self.client()
	switch {
	case sent.Duplicate || sent.Waits != "" || sent.RecipientStopped:
		// the result says what holds it
	case sent.RecipientState == AgentStateOffline:
		says = " It reads this once its run is open again."
	case sent.RecipientState == AgentStateWaiting || sent.RecipientState == AgentStateBlocked:
		says = " It reads this once it goes on."
	case sent.RecipientState == AgentStateWorking:
		says = " It reads this before its next request." + agentPromptReport(sent.Message)
	case sent.RecipientState != AgentStateIdle || err != nil:
	default:
		if why := caller.promptStartsNothing(client, sent.Message, automatic); why != "" {
			says = agentPromptWaits(why)
			break
		}
		status := client.awaitPromptMet(ctx, sent.Message.To.Name)
		if status == nil {
			says = agentPromptUnseen
			break
		}
		met.RecipientState, met.RecipientStopped = status.State, status.stopped()
		refusal, limited := agentWakeRefusalOf(status)
		switch {
		case met.RecipientStopped:
		case met.RecipientState == AgentStateWorking || met.RecipientState == AgentStateWaiting:
			says = " It was idle and has started a turn, which reads this." + agentPromptReport(sent.Message)
		case limited:
			says = agentPromptWaits(agentWakeLimitReason(refusal))
		default:
			says = agentPromptUnseen
		}
	}
	result := agentSendToolResultOf(&met, self.zone())
	return &AgentsToolAnswer{Text: result.text() + says, Data: result}
}

// Said of an idle agent whose status doesn't show yet that it started.
const agentPromptUnseen = " Its status doesn't show yet that it started on this: agent_list shows it working once it has."

// Said of an idle agent that the prompt doesn't start.
func agentPromptWaits(why string) string {
	return " This starts no turn of it: " + why + ". It reads this at its next turn, which a message of your person's to it starts."
}

// Where the report goes that something at work will give, for a prompt that sends it to the person.
func agentPromptReport(message *AgentMessage) string {
	if message.ReplyTo == nil {
		return ""
	}
	return " Its report goes to your person in that thread."
}

// Why the caller's prompt starts no turn of an idle agent elsewhere, "" where it starts one within the limits: what the
// receiving device holds it to (agentsPlace.personsPrompt, RecordApprovals.promptApproved), in the caller's words.
func (self *AgentsToolCaller) promptStartsNothing(client *AgentsClient, message *AgentMessage, automatic bool) string {
	approved := len(message.Effect) != 0
	place, err := client.placeWithRepo()
	switch {
	case err != nil:
		return ""
	case !place.authority.UntaggedConsented(place.sidecarId, place.memberId):
		return "only an agent on your person's own device starts one elsewhere"
	case self.LimitedUse != nil && self.LimitedUse():
		return "your run has read what may be used for nothing else, a connected calendar for example"
	case approved && automatic:
		return "the automatic check let it pass, and only your person's own yes starts one"
	case approved:
		return ""
	case self.Tainted != nil && self.Tainted():
		return "your run has read content that nobody vouches for, and your person approved no prompt"
	case !self.forPerson:
		return "your person didn't prompt the run you work in"
	case message.ReplyTo == nil:
		return "your person's own inbox isn't known here yet"
	}
	return ""
}

// The status of the member's agent name as soon as it shows what became of a message to it: at work, stopped, or its
// messages held past a wake limit since. Its newest one once SkillSettings.PromptStartTimeout has passed, nil for none.
func (self *AgentsClient) awaitPromptMet(ctx context.Context, name AgentName) *AgentStatusRead {
	var newest *AgentStatusRead
	firstVersion := uint64(0)
	// one look, and what the next one waits for, nil where there is none
	look := func() <-chan struct{} {
		if read, err := self.Status(ctx, name); err == nil && read.Status != nil {
			if newest == nil {
				firstVersion = read.Version
			}
			newest = read
			_, limited := agentWakeRefusalOf(read)
			if read.State != AgentStateIdle || read.stopped() || limited && firstVersion < read.Version {
				return nil
			}
		}
		if self.settings.PromptStartTimeout <= 0 {
			return nil
		}
		next := make(chan struct{})
		self.clock.AfterFunc(self.settings.PromptStartPollInterval, func() { close(next) })
		return next
	}
	next := look()
	if next == nil {
		return newest
	}
	wait := &HarnessWait{Row: "K-145", Cause: HarnessWaitAgent, Holds: HarnessWaitHoldsCall, On: fmt.Sprintf("%s to start on its prompt", name),
		Deadline: self.clock.Now().Add(self.settings.PromptStartTimeout), again: look}
	// a caller outside a Harness has no run whose waits are counted
	harness := &Harness{clock: self.clock}
	if call, ok := HarnessCallFromContext(ctx); ok && call.run != nil && call.run.harness != nil {
		harness, wait.RunId, wait.AgentId, wait.CallId = call.run.harness, call.run.Id(), call.AgentId(), call.ToolCallId()
	}
	if err := harness.Wait(ctx, wait, next, func() error { return nil }); err != nil && newest == nil {
		return nil
	}
	return newest
}

// The wake limit that an idle agent's status says its messages wait past. The status is its writer's text, which a run
// that read anything may have worded, so it is held to the Harness's own words and nothing of it is handed on.
func agentWakeRefusalOf(status *AgentStatusRead) (AgentWakeRefusal, bool) {
	for _, refusal := range []AgentWakeRefusal{AgentWakeRefusalHour, AgentWakeRefusalSender, AgentWakeRefusalThread} {
		if status.State == AgentStateIdle && status.Status != nil && status.Status.Activity == agentWakeLimitActivity(refusal) {
			return refusal, true
		}
	}
	return "", false
}

// The tools whose call sends one message to one named agent.
func agentSendsOne(tool string) bool {
	return slices.Contains([]string{AgentToolSend, HarnessToolAgentPrompt}, tool)
}

//go:build !ios_extension && !sidecar_http

// agent_prompt to an agent of another Harness of the member's, an enclave's among them (DESIGN-COMPUTE §7.10's
// agent_prompt row, §20.7's managed work row; ENC-2). An agent of this Harness takes its prompt directly
// (harness_tool_agents.go); any other gets a message in a thread of its inbox, which it reads at its next turn: no message
// but the person's own starts one in this release (owner decision 1477).
//
//	thread    the one named, else the caller's open thread with that agent, else a new one
//	reply_to  the person's me where a person started the calling run, so the report goes to them on every device and
//	          does not wake the caller
//	taint     the calling run's, read at the write. Into an enclave that reaches out it is kind 24 from a tainted run,
//	          filed for agent_prompt as agent_send files its own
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
	return agentPromptAnswer(sent), nil
}

// What a prompt to an agent elsewhere answers the caller.
func agentPromptAnswer(sent *AgentSendResult) *AgentsToolAnswer {
	result := agentSendToolResultOf(sent)
	if sent.RecipientState == AgentStateIdle && !sent.RecipientStopped && !sent.Duplicate && sent.Waits == "" {
		// nobody else's message starts a turn in this release (§20.7, owner decision 1477)
		result.Waits = fmt.Sprintf("%s's next turn, which your person starts by writing to it", result.To)
	}
	text := result.text()
	if sent.Message.ReplyTo != nil {
		text += " Its report goes to your person in that thread."
	}
	return &AgentsToolAnswer{Text: text, Data: result}
}

// The tools whose call sends one message to one named agent.
func agentSendsOne(tool string) bool {
	return slices.Contains([]string{AgentToolSend, HarnessToolAgentPrompt}, tool)
}

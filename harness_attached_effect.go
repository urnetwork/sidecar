//go:build !ios_extension && !sidecar_http

// Attachments carry no connector token or model API. Each write is a
// request in one verified session's own agent inbox. A tainted request or
// steer spends an exact, single-use kind-24 review (rule 17).

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

var errAttachedLimited = errors.New("service_model")

// A resolved task. The private preflight runs both before filing and in the
// effect itself. In particular the caller cannot change agent or model while
// approval is pending.
type attachedAction struct {
	vault    *attachedVault
	caller   *AgentsToolCaller
	args     *AgentSendArgs
	prepared *agentPreparedSend
	choice   *AttachedModelChoice
	opening  *AgentMessageRead
	review   string
	recheck  func(ctx context.Context) error
}

// No request or steer on a run carrying limited_use. An unreadable mark is
// a refusal. Withdrawal still works, since it sends no new task.
func (self *AgentsToolCaller) attachedAllowed() error {
	if self == nil || self.LimitedUse == nil || self.LimitedUse() {
		return errAttachedLimited
	}
	return nil
}

// Match a single recipient with an active card. A session on another host
// or under another name cannot inherit a former destination's approval.
func (self *attachedVault) checkRoute(ctx context.Context, choice *AttachedModelChoice, to *AgentAddress) error {
	offer := choice.offer
	if to == nil || to.MemberId != self.place.memberId || to.Name != offer.session.Agent || offer.stale ||
		!self.place.attachedWriter(offer.hostId, false) || !self.place.attachedWriter(self.place.sidecarId, true) {
		return errAttachedStale
	}
	card, err := self.agents.readCard(ctx, self.place, to.Name)
	if err != nil || card == nil || card.Card == nil || card.Card.Person() || card.Card.IsRetired() ||
		card.Card.SidecarId != offer.hostId || card.Card.AgentId != offer.agentId || card.Card.AgentRepo != to.RepoId {
		return errAttachedStale
	}
	return nil
}

// Read one initiating agent's task, including on a non-interactive host.
func (self *attachedVault) agentTask(ctx context.Context, id string, from AgentName) (*attachedCard, error) {
	card, err := self.task(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := self.askedBy(card, from); err != nil {
		return nil, err
	}
	if card.finished() || card.withdrawing {
		return nil, errAttachedStale
	}
	return card, nil
}

// Build the daemon's action from the verified agent, not from a caller's
// provenance claim. The only outbound members are the operation's own.
func (self *AgentsTools) attachedWrite(ctx context.Context, caller *AgentsToolCaller, name string, data []byte) (*attachedAction, []*AttachedModelChoice, error) {
	source := self.args.attached
	if source == nil || caller == nil {
		return nil, nil, ErrAgentToolsUnavailable
	}
	if name != "harness_run_stop" {
		if err := caller.attachedAllowed(); err != nil {
			return nil, nil, err
		}
	}
	vault, err := source.attachedVault()
	if err != nil {
		return nil, nil, err
	}
	args := &AgentSendArgs{RunId: caller.RunId, ToolCallId: caller.ToolCallId, Tainted: caller.tainted()}
	if _, enclave := vault.place.authority.EnclaveOf(vault.place.sidecarId); enclave && name != "harness_run_stop" && !args.Tainted {
		return nil, nil, ErrAgentSendOutward
	}
	run := &AgentAttachedRun{}
	action := &attachedAction{vault: vault, caller: caller, args: args}
	var id string
	switch name {
	case "harness_run":
		request := &AttachedTaskInput{}
		if vault.decode(data, request) != nil {
			return nil, nil, errAttachedInput
		}
		if caller.AttachedHarness != "" {
			// The harness the caller named is refused by its own rule, even
			// if no session of it is open.
			if !aclAttachedProvider("harness:" + caller.AttachedHarness) {
				return nil, nil, errAttachedInput
			}
			if err := source.checkAttachedModel(ctx, caller.AttachedHarness); err != nil {
				return nil, nil, err
			}
		}
		choices, err := source.attachedTaskChoices(ctx, vault, request.Model)
		if err != nil {
			return nil, nil, err
		}
		choices = attachedHarnessChoices(choices, caller.AttachedHarness)
		start := request.start()
		start.Offer = caller.attachedOffer
		matches, err := start.match(choices)
		if err != nil {
			return nil, nil, source.attachedNoSession(ctx, vault, request.Model, caller.AttachedHarness, err)
		}
		if len(matches) != 1 {
			return nil, matches, nil
		}
		choice := matches[0]
		if err := source.reviewAttached(ctx, choice, nil); err != nil {
			return nil, nil, err
		}
		args.To = choice.offer.session.Agent
		run = &AgentAttachedRun{Op: "request", Model: choice.Name, Offer: choice.offer.name(), Effort: choice.Effort,
			WhenBusy: choice.busyChoice(request.WhenBusy), Task: request.Task, Dir: request.Dir, ReadOnly: request.ReadOnly}
		action.choice = choice
	case "harness_run_steer":
		steer := &AttachedTaskSteer{}
		if vault.decode(data, steer) != nil || steer.Run == "" {
			return nil, nil, errAttachedInput
		}
		id = steer.Run
		if steer.Mode == "" {
			steer.Mode = "steer"
		}
		run = &AgentAttachedRun{Op: "steer", Mode: steer.Mode, Text: &steer.Text}
	case "harness_run_stop":
		stop := &AttachedTaskStop{}
		if vault.decode(data, stop) != nil || stop.Run == "" {
			return nil, nil, errAttachedInput
		}
		id = stop.Run
		run.Op = "stop"
	default:
		return nil, nil, errAttachedInput
	}
	if !run.valid(vault.agents.settings) {
		return nil, nil, errAttachedInput
	}
	args.From, err = self.agent(ctx, vault.agents, caller)
	if err != nil {
		return nil, nil, err
	}
	if id != "" {
		card, err := vault.agentTask(ctx, id, args.From)
		if err != nil {
			return nil, nil, err
		}
		if run.Op == "steer" {
			if card.Steer == "" {
				return nil, nil, errAttachedInput
			}
			if card.Steer == "after_turn" && run.Mode != "follow_up" {
				return nil, nil, ErrAttachedTaskFollowUp
			}
			action.choice, _, err = source.attachedContinuation(ctx, vault, card.opening)
			if err != nil {
				return nil, nil, err
			}
		} else if !card.Stoppable {
			return nil, nil, errAttachedStale
		}
		action.opening = card.opening
		args.Thread = card.opening.Message.Thread
		args.ThreadRepoId = card.opening.RepoId
		args.To = card.opening.Message.To.Name
	}
	prepared, err := vault.agents.prepareSend(ctx, args, false, AgentMessageKindRun)
	if err != nil {
		return nil, nil, err
	}
	if prepared.crossMember() || prepared.message.To == nil || prepared.message.To.MemberId != vault.place.memberId ||
		prepared.place.sidecarId != vault.place.sidecarId || prepared.place.memberId != vault.place.memberId {
		return nil, nil, ErrAgentsNotWriter
	}
	if action.opening != nil && (prepared.message.From != action.opening.Message.From || *prepared.message.To != *action.opening.Message.To) {
		return nil, nil, errAttachedStale
	}
	action.prepared = prepared
	prepared.message.Run = run
	if action.choice != nil {
		identity := source.Identity()
		if identity == nil {
			return nil, nil, errAttachedStale
		}
		action.review, err = action.choice.switchReview(identity.NetworkId, identity.Generation, vault.place)
		if err != nil {
			return nil, nil, err
		}
	}
	action.recheck = func(ctx context.Context) error {
		current, err := source.attachedVault()
		if err != nil {
			return err
		}
		if current.place.sidecarId != vault.place.sidecarId || current.place.memberId != vault.place.memberId {
			return errAttachedStale
		}
		agent, err := current.agents.ownCard(ctx, current.place, args.From)
		if err != nil || agent.Card == nil || agent.Card.AgentId != prepared.message.From.AgentId || agent.Card.IsRetired() {
			return errAttachedStale
		}
		if id != "" {
			card, err := current.agentTask(ctx, id, args.From)
			if err != nil || card.opening.Message.Id != action.opening.Message.Id || card.latest+1 != prepared.message.Seq {
				return errAttachedStale
			}
			if run.Op == "stop" {
				if !card.Stoppable {
					return errAttachedStale
				}
				return nil
			}
			if card.Steer == "" || card.Steer == "after_turn" && run.Mode != "follow_up" {
				return errAttachedStale
			}
		}
		if err := caller.attachedAllowed(); err != nil {
			return err
		}
		// A new mark cannot invalidate the provenance checked before review
		// and still let the previously prepared message leave.
		if args.Tainted != caller.tainted() {
			return ErrAgentSendOutward
		}
		opening := action.opening
		if opening == nil {
			opening = &AgentMessageRead{Message: prepared.message}
		}
		choice, review, err := source.attachedContinuation(ctx, current, opening)
		if err != nil {
			return err
		}
		if review != action.review {
			return errAttachedStale
		}
		return current.checkRoute(ctx, choice, prepared.message.To)
	}
	if err := action.recheck(ctx); err != nil {
		return nil, nil, err
	}
	return action, nil, nil
}

// Keep all task bytes in the body. The labels and routing fields, including
// the disclosure and exact registration digest, are signed alongside it.
func (self *attachedAction) approval() (*AgentTaintedSend, error) {
	if self.choice == nil {
		return nil, ErrAgentSendOutward
	}
	task := self.prepared.message.Run
	tool, mode, id := "harness_run", "1 request", "new"
	text := task.Task
	if task.Op == "steer" {
		tool, mode, id = "harness_run_steer", "2 steer", self.opening.Message.Thread.String()
		if task.Mode == "follow_up" {
			mode = "3 follow_up"
		}
		text = *task.Text
		task = self.opening.Message.Run
	}
	busy := task.WhenBusy
	if busy == "" {
		busy = "auto"
	}
	dir := task.Dir
	if dir == "" {
		dir = "session directory"
	}
	choice := self.choice
	route := sha256.Sum256([]byte(self.review))
	values := []string{choice.Binary, choice.Device, choice.Session, choice.Project, string(choice.offer.session.Agent),
		choice.Name, choice.Effort, mode, busy, dir, strconv.FormatBool(task.ReadOnly), id, choice.Permission, hex.EncodeToString(route[:])}
	if len(values) != len(approvalHarnessLabels) {
		return nil, ErrAgentSendOutward
	}
	lines := []string{}
	for i, value := range values {
		lines = append(lines, approvalHarnessLabels[i]+" = "+value)
	}
	reasons := []string{}
	if self.caller.TaintReasons != nil {
		for _, reason := range self.caller.TaintReasons() {
			if strings.TrimSpace(string(reason)) != "" && !slices.Contains(reasons, string(reason)) {
				reasons = append(reasons, string(reason))
			}
		}
	}
	if len(reasons) == 0 {
		reasons = append(reasons, string(RunTaintFileMissing))
	}
	body := []byte(text)
	hash := sha256.Sum256(body)
	stored, err := NewCanonicalAction(&protocol.CanonicalAction{
		Kind: uint32(SidecarActionTaintedSend), Version: canonicalActionVersionCompute,
		Auto: SafetyAutoFields(SidecarActionTaintedSend, &SafetyAutoFacts{HarnessRun: true, Text: text}, nil),
		DeviceAction: &protocol.DeviceActionFields{Tool: self.caller.tool(tool), Target: choice.offer.name(), Title: "Task for an attached session",
			Lines: lines, Body: body, BodySha256: hash[:], TaintReasons: reasons},
	})
	if err != nil {
		return nil, err
	}
	effect := &AgentTaintedSend{prepared: self.prepared, client: self.vault.agents, recheck: self.recheck}
	effect.request = &HarnessAuthorizeRequest{Kind: SidecarActionTaintedSend, Action: stored, PolicyRisk: SidecarRiskNormal,
		AgentAskedRisk: SidecarRiskNormal, Effect: effect}
	return effect, nil
}

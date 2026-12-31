//go:build !ios_extension && !sidecar_http

// The person's typed input path. The SDK and a confirmed daemon peer use
// this surface. A tool does not get an answer operation or a way to record
// disclosure consent. A call always uses this one Sidecar's active member.

package sidecar

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"
	"strings"
)

// Only one of text and a switch can be requested.
type attachedSteer struct {
	Run      string `json:"run"`
	Text     string `json:"text,omitempty"`
	Mode     string `json:"mode,omitempty"`
	WhenBusy string `json:"when_busy,omitempty"`
}

// Require explicit allow or deny. A missing choice is not a denial.
type attachedAnswer struct {
	Run    string `json:"run"`
	Prompt string `json:"prompt"`
	Allow  *bool  `json:"allow"`
}

// An authenticated operation names one task.
type attachedStop struct {
	Run string `json:"run"`
}

// Reject aliases, duplicate members, caller-assigned provenance and trailing data.
func (self *attachedVault) decode(data json.RawMessage, into any) error {
	if len(data) > self.agents.settings.MessageMaxByteCount || jsontext.Value(data).Kind() != '{' ||
		jsonv2.Unmarshal(data, into, jsonv2.RejectUnknownMembers(true)) != nil {
		return errAttachedInput
	}
	return nil
}

// Resolve the thread from its authenticated repo on every use. A locally
// supplied display copy is never a source of permission or run state.
func (self *attachedVault) task(ctx context.Context, id string) (*attachedCard, error) {
	threadId, err := ParseAgentThreadId(ToolIdDigits(id))
	if err != nil {
		return nil, errAttachedInput
	}
	_, thread, err := agentsThreadRepo(ctx, self.agents, "", threadId)
	if err != nil {
		return nil, err
	}
	card, err := self.card(ctx, thread, nil)
	if err != nil {
		return nil, errAttachedStale
	}
	return card, nil
}

// A task this very device sent and that has not ended.
func (self *attachedVault) current(ctx context.Context, id string) (*attachedCard, error) {
	card, err := self.task(ctx, id)
	if err != nil {
		return nil, err
	}
	if card.opening.SignerSidecarId != self.place.sidecarId || card.finished() {
		return nil, errAttachedStale
	}
	return card, nil
}

// The one owner check of an agent's task, whichever operation asks: its
// opening was signed on this very device, by the agent from.
func (self *attachedVault) askedBy(card *attachedCard, from AgentName) error {
	opening := card.opening
	if opening.SignerSidecarId != self.place.sidecarId || opening.Message.From.Person || opening.Message.From.Name != from {
		return ErrAttachedTaskOther
	}
	return nil
}

// A repo whose first key this device can wait for, as EvsRepo is.
type attachedRepoKeys interface {
	awaitRepoKey(ctx context.Context) (waited bool, err error)
}

var _ attachedRepoKeys = (*EvsRepo)(nil)

// An app action may only continue a thread initiated on this very device.
func (self *attachedVault) postPerson(ctx context.Context, agent AgentName, card *attachedCard, run *AgentAttachedRun) (*AgentSendResult, error) {
	return self.landPerson(ctx, agent, card, run, nil)
}

// Check the exact model, registration and disclosure again after the
// person has decided. Only the authorized acknowledgement can change.
func (self *Sidecar) postReviewedPerson(ctx context.Context, vault *attachedVault, choice *AttachedModelChoice, card *attachedCard, run *AgentAttachedRun) (*AgentSendResult, error) {
	identity := self.Identity()
	if identity == nil || choice == nil || choice.Disclosure == nil {
		return nil, errAttachedStale
	}
	reviewed := *choice
	notice := *choice.Disclosure
	notice.Acknowledged = true
	reviewed.Disclosure = &notice
	expected, err := reviewed.switchReview(identity.NetworkId, identity.Generation, vault.place)
	if err != nil {
		return nil, err
	}
	return vault.landPerson(ctx, choice.offer.session.Agent, card, run, func(message *AgentMessage) error {
		current, err := self.attachedVault()
		if err != nil {
			return err
		}
		opening := &AgentMessageRead{Message: message}
		if card != nil {
			opening = card.opening
		}
		choice, review, err := self.attachedContinuation(ctx, current, opening)
		if err != nil {
			return err
		}
		if !current.place.attachedWriter(current.place.sidecarId, false) {
			return errAttachedStale
		}
		if review != expected {
			if choice.movedPath(&reviewed, expected, identity.NetworkId, identity.Generation, current.place) {
				return errAttachedMoved
			}
			return errAttachedStale
		}
		return current.checkRoute(ctx, choice, message.To)
	})
}

// The device policy and current thread must still match at the moment of
// writing. A stop or answer never grants an additional task.
func (self *attachedVault) landPerson(ctx context.Context, agent AgentName, card *attachedCard, run *AgentAttachedRun, check func(*AgentMessage) error) (*AgentSendResult, error) {
	args := &AgentSendArgs{Person: true, To: agent}
	if card != nil {
		args.Thread = card.opening.Message.Thread
		args.ThreadRepoId = card.opening.RepoId
		args.To = card.opening.Message.To.Name
	}
	prepared, err := self.agents.prepareSend(ctx, args, false, AgentMessageKindRun)
	if err != nil {
		return nil, err
	}
	// The agent's card and its session show here as soon as they are written, and the key of the agent's own repo comes
	// from the device that made it, seconds later where that device found no reader key of this one: the person's task
	// waits for it (DESIGN 11.11's first key row).
	if keys, ok := self.agents.args.Repo(prepared.repoId).(attachedRepoKeys); ok {
		waited, err := keys.awaitRepoKey(ctx)
		if err != nil {
			return nil, err
		}
		if waited {
			// composed again, so all that follows judges the agent as it is now
			if prepared, err = self.agents.prepareSend(ctx, args, false, AgentMessageKindRun); err != nil {
				return nil, err
			}
		}
	}
	if prepared.place.memberId != self.place.memberId || prepared.place.sidecarId != self.place.sidecarId ||
		prepared.crossMember() || prepared.message.To == nil || prepared.message.To.MemberId != self.place.memberId ||
		!prepared.place.attachedWriter(self.place.sidecarId, false) {
		return nil, ErrAgentsNotWriter
	}
	if card != nil {
		current, err := self.current(ctx, card.Id)
		if err != nil || prepared.message.Seq != current.latest+1 || current.opening.Message.Id != card.opening.Message.Id ||
			current.withdrawing || *prepared.message.To != *current.opening.Message.To || current.hostId != card.hostId ||
			run.Op == "stop" && (!current.Stoppable || card.started != current.started) || run.Op == "steer" && current.Steer == "" {
			return nil, errAttachedStale
		}
		card = current
	}
	prepared.message.Run = run
	id, err := agentSendMessageId(args)
	if err != nil {
		return nil, err
	}
	if run.Op == "stop" && card != nil && !card.started {
		id = attachedWithdrawalId(card.opening)
	}
	if run.Op == "answer" {
		// Two racing taps, including contradictory decisions, target one
		// create-only path. A late answer cannot consume a later prompt.
		if card == nil || !card.answerable(run.Prompt, self.agents.clock.Now()) {
			return nil, errAttachedStale
		}
		id = AgentMessageId(agentMessageDerived("urnetwork-sidecar-v1/attached-answer", args.Thread[:], []byte(run.Prompt), self.place.sidecarId[:]))
	}
	if check != nil {
		if err := check(prepared.message); err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return self.agents.landPrepared(ctx, prepared, id)
}

// Check the model before any consent write. Recheck the original text and
// version against the current signed release before recording an acknowledgment.
func (self *Sidecar) reviewAttached(ctx context.Context, choice *AttachedModelChoice, ack *attachedNoticeId) error {
	if err := self.checkAttachedModel(ctx, choice.Binary); err != nil {
		return err
	}
	notice := choice.Disclosure
	if notice == nil || notice.Id != "harness:"+choice.Binary {
		return errAttachedDisclosure
	}
	if ack != nil {
		if ack.Id != notice.Id || ack.Version != notice.Version {
			return errAttachedDisclosure
		}
		// the page is accepted on its own, never by naming a session's text
		if !notice.Acknowledged && !notice.OnPage {
			if err := self.AckComputeDisclosureShown(ctx, notice.shown, SidecarActConfirmed); err != nil {
				return err
			}
		}
	}
	check, err := self.ComputeDisclosureCheck()
	if err != nil {
		return err
	}
	return check.requireHarness(ctx, choice.Binary)
}

// A model that the person names binds no path, so where only that moved since
// the sessions were listed, they are listed and checked again, once. A choice
// they picked from a list is refused, as for any other change.
func (self *Sidecar) startAttachedPerson(ctx context.Context, vault *attachedVault, request *attachedStart) (*attachedStartResult, error) {
	result, err := self.startListedPerson(ctx, vault, request)
	if request.Offer == "" && errors.Is(err, errAttachedMoved) {
		return self.startListedPerson(ctx, vault, request)
	}
	return result, err
}

// The review is for one exact issuer, agent, session, effort and current
// disclosure, even if two similarly named sessions are available.
func (self *Sidecar) startListedPerson(ctx context.Context, vault *attachedVault, request *attachedStart) (*attachedStartResult, error) {
	choices, err := self.attachedTaskChoices(ctx, vault, request.Model)
	if err != nil {
		return nil, err
	}
	matches, err := request.match(choices)
	if err != nil {
		return nil, self.attachedNoSession(ctx, vault, request.Model, "", err)
	}
	if len(matches) != 1 {
		result := &attachedStartResult{Choices: matches}
		for _, choice := range matches {
			result.Matches = append(result.Matches, choice.Id)
		}
		return result, nil
	}
	choice := matches[0]
	run := &AgentAttachedRun{Op: "request", Model: choice.Name, Effort: choice.Effort, Offer: choice.offer.name(), Task: request.Task,
		WhenBusy: choice.busyChoice(request.WhenBusy), Dir: request.Dir, ReadOnly: request.ReadOnly, Program: request.Program}
	if !run.valid(vault.agents.settings) || request.Disclosure != nil && request.Offer == "" {
		return nil, errAttachedInput
	}
	if err := self.reviewAttached(ctx, choice, request.Disclosure); err != nil {
		return nil, err
	}
	sent, err := self.postReviewedPerson(ctx, vault, choice, nil, run)
	if err != nil {
		return nil, err
	}
	return &attachedStartResult{Run: sent.Message.Thread.String()}, nil
}

// A steer keeps the original destination and the session's exact offered
// model. A restricted change or an expired offer closes the route.
func (self *Sidecar) steerAttachedPerson(ctx context.Context, vault *attachedVault, input *attachedSteer) error {
	card, err := vault.current(ctx, input.Run)
	if err != nil {
		return err
	}
	if !card.opening.isOwnPerson() || card.withdrawing {
		return errAttachedStale
	}
	if input.WhenBusy != "" {
		return self.switchAttached(ctx, vault, card, input)
	}
	if card.Steer == "" || strings.TrimSpace(input.Text) == "" {
		return errAttachedInput
	}
	if input.Mode == "" {
		input.Mode = "steer"
		if card.Steer == "after_turn" {
			input.Mode = "follow_up"
		}
	}
	run := &AgentAttachedRun{Op: "steer", Mode: input.Mode, Text: &input.Text}
	if card.Steer == "after_turn" && run.Mode != "follow_up" || !run.valid(vault.agents.settings) {
		return errAttachedInput
	}
	choices, err := self.attachedChoices(ctx, vault)
	if err != nil {
		return err
	}
	request := card.opening.Message.Run
	for _, choice := range choices {
		if choice.Closed || choice.offer.name() != request.Offer || choice.Name != request.Model ||
			choice.Effort != request.Effort || choice.offer.session.Agent != card.opening.Message.To.Name {
			continue
		}
		if err := self.reviewAttached(ctx, choice, nil); err != nil {
			return err
		}
		_, err = self.postReviewedPerson(ctx, vault, choice, card, run)
		return err
	}
	return errAttachedStale
}

// What the person reads before they have any agent, whose first one makes the agents repo: no task and no open session.
// Anything else keeps cause.
func attachedReadBeforeAgents(method string, input json.RawMessage, cause error) (json.RawMessage, error) {
	switch {
	case method != "runs.offers" && method != "runs.list":
		return nil, cause
	case len(input) == 0:
		return json.RawMessage("[]"), nil
	case method == "runs.offers":
		return nil, errAttachedSession
	default:
		return nil, errAttachedInput
	}
}

// The person's authenticated app or confirmed control caller, never an agent.
func (self *Sidecar) AttachedRunAsPerson(ctx context.Context, method string, input json.RawMessage) (json.RawMessage, error) {
	vault, err := self.attachedVault()
	if errors.Is(err, ErrAgentsRepoAbsent) {
		return attachedReadBeforeAgents(method, input, err)
	}
	if err != nil {
		return nil, err
	}
	if !vault.place.attachedWriter(vault.place.sidecarId, false) {
		return nil, ErrAgentsNotWriter
	}
	var result any = true
	switch method {
	case "runs.offers", "runs.list":
		if method == "runs.offers" {
			if len(input) != 0 {
				match := &attachedSearch{}
				if err := vault.decode(input, match); err != nil {
					return nil, err
				}
				choices, readErr := self.attachedTaskChoices(ctx, vault, match.Model)
				if readErr != nil {
					return nil, readErr
				}
				if result, err = match.find(choices); err != nil {
					err = self.attachedNoSession(ctx, vault, match.Model, "", err)
				}
			} else {
				choices, readErr := self.attachedChoices(ctx, vault)
				if readErr != nil {
					return nil, readErr
				}
				result = attachedVisibleChoices(choices, func(binary string) error {
					return self.checkAttachedModel(ctx, binary)
				})
			}
		} else {
			if len(input) != 0 {
				return nil, errAttachedInput
			}
			var offers []*attachedOffer
			if offers, err = vault.offers(ctx); err == nil {
				result, err = vault.cards(ctx, offers)
			}
		}
	case "runs.start":
		request := &attachedStart{}
		if err = vault.decode(input, request); err == nil {
			result, err = self.startAttachedPerson(ctx, vault, request)
		}
	case "runs.steer":
		steer := &attachedSteer{}
		if err = vault.decode(input, steer); err == nil {
			err = self.steerAttachedPerson(ctx, vault, steer)
		}
	case "runs.stop":
		stop := &attachedStop{}
		if err := vault.decode(input, stop); err != nil {
			return nil, err
		}
		card, readErr := vault.current(ctx, stop.Run)
		if readErr != nil {
			return nil, readErr
		}
		if !card.Stoppable || !card.opening.isOwnPerson() {
			return nil, errAttachedStale
		}
		_, err = vault.postPerson(ctx, "", card, &AgentAttachedRun{Op: "stop"})
	case "runs.answer":
		answer := &attachedAnswer{}
		if err := vault.decode(input, answer); err != nil || answer.Allow == nil {
			return nil, errAttachedInput
		}
		card, readErr := vault.current(ctx, answer.Run)
		if readErr != nil {
			return nil, readErr
		}
		decision := "deny"
		if *answer.Allow {
			decision = "allow"
		}
		_, err = vault.postPerson(ctx, "", card, &AgentAttachedRun{Op: "answer", Prompt: ToolIdDigits(answer.Prompt), Decision: decision})
	default:
		return nil, errAttachedInput
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

// The same closed search serves a task, an explicit terminal search and
// a tool. The broad directory instead silently omits prohibited sessions.
func (self *Sidecar) attachedTaskChoices(ctx context.Context, vault *attachedVault, selector string) ([]*AttachedModelChoice, error) {
	gate, err := self.attachedGate(ctx)
	if err != nil {
		return nil, err
	}
	if err := gate.attachedSelector(selector); err != nil {
		return nil, err
	}
	choices, err := self.attachedChoices(ctx, vault)
	if err != nil {
		return nil, err
	}
	// The directory read may span a policy change. Never match a hidden
	// model by its alias, its project, its effort or an old offer id.
	gate, err = self.attachedGate(ctx)
	if err != nil {
		return nil, err
	}
	if err := gate.attachedSelector(selector); err != nil {
		return nil, err
	}
	return attachedVisibleChoices(choices, gate.allowsAttached), nil
}

// No open session offers the model named. The person's own agent cards keep the
// harness and the model each closed session ran, so the refusal names the
// harnesses that offered it before, and says to open one (Q-HARN-20). It names
// none the current policy refuses, and keeps any other refusal as it is.
func (self *Sidecar) attachedNoSession(ctx context.Context, vault *attachedVault, model string, binary string, cause error) error {
	if cause != errAttachedSession || model == "" {
		return cause
	}
	listed, err := vault.agents.List(ctx, &AgentListArgs{IncludeRetired: true})
	if err != nil {
		return cause
	}
	names := attachedOfferedBefore(listed.Agents, model, binary, func(harness string) bool {
		return self.checkAttachedModel(ctx, harness) == nil
	})
	if len(names) == 0 {
		return cause
	}
	return &AttachedSessionClosedError{Harnesses: names}
}

// The display names of the connected harnesses the person's agents ran model
// in, sorted: only binary's where the caller named one, and none admits
// refuses.
func attachedOfferedBefore(agents []*AgentListEntry, model string, binary string, admits func(harness string) bool) []string {
	names := []string{}
	for _, agent := range agents {
		name := attachedDisplayName(agent.Harness)
		if name == "" || !agent.Trusted || agent.Model == "" || binary != "" && agent.Harness != binary || slices.Contains(names, name) ||
			!HarnessModelNamed("harness/"+agent.Harness+"/"+agent.Model, model) || !admits(agent.Harness) {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Personal offers hide refused sessions before matching a name or
// disclosing the project. One current decision covers the rows of a
// binary in this snapshot. Starting a run rereads both policies.
func attachedVisibleChoices(choices []*AttachedModelChoice, check func(string) error) []*AttachedModelChoice {
	allowed := map[string]bool{}
	visible := []*AttachedModelChoice{}
	for _, choice := range choices {
		if _, seen := allowed[choice.Binary]; !seen {
			allowed[choice.Binary] = check(choice.Binary) == nil
		}
		if allowed[choice.Binary] {
			visible = append(visible, choice)
		}
	}
	return visible
}

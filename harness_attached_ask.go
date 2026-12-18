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
func (self *attachedVault) current(ctx context.Context, id string) (*attachedCard, error) {
	threadId, err := ParseAgentThreadId(id)
	if err != nil {
		return nil, errAttachedInput
	}
	_, thread, err := agentsThreadRepo(ctx, self.agents, "", threadId)
	if err != nil {
		return nil, err
	}
	card, err := self.card(ctx, thread, nil)
	if err != nil || card.opening.SignerSidecarId != self.place.sidecarId || card.finished() {
		return nil, errAttachedStale
	}
	return card, nil
}

// An app action may only continue a thread initiated on this very device.
func (self *attachedVault) postPerson(ctx context.Context, agent AgentName, card *attachedCard, run *AgentAttachedRun) (*AgentSendResult, error) {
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
		if !notice.Acknowledged {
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

// The review is for one exact issuer, agent, session, effort and current
// disclosure, even if two similarly named sessions are available.
func (self *Sidecar) startAttachedPerson(ctx context.Context, vault *attachedVault, request *attachedStart) (*attachedStartResult, error) {
	choices, err := self.attachedChoices(ctx, vault)
	if err != nil {
		return nil, err
	}
	matches, err := request.match(choices)
	if err != nil {
		return nil, err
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
		WhenBusy: request.WhenBusy, Dir: request.Dir, ReadOnly: request.ReadOnly}
	if !run.valid(vault.agents.settings) || request.Disclosure != nil && request.Offer == "" {
		return nil, errAttachedInput
	}
	if err := self.reviewAttached(ctx, choice, request.Disclosure); err != nil {
		return nil, err
	}
	sent, err := vault.postPerson(ctx, choice.offer.session.Agent, nil, run)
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
	if !run.valid(vault.agents.settings) {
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
		_, err = vault.postPerson(ctx, "", card, run)
		return err
	}
	return errAttachedStale
}

// The person's authenticated app or confirmed control caller, never an agent.
func (self *Sidecar) AttachedRunAsPerson(ctx context.Context, method string, input json.RawMessage) (json.RawMessage, error) {
	vault, err := self.attachedVault()
	if err != nil {
		return nil, err
	}
	if !vault.place.attachedWriter(vault.place.sidecarId, false) {
		return nil, ErrAgentsNotWriter
	}
	var result any = true
	switch method {
	case "runs.offers", "runs.list":
		if len(input) != 0 {
			return nil, errAttachedInput
		}
		if method == "runs.offers" {
			result, err = self.attachedChoices(ctx, vault)
		} else {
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
		_, err = vault.postPerson(ctx, "", card, &AgentAttachedRun{Op: "answer", Prompt: answer.Prompt, Decision: decision})
	default:
		return nil, errAttachedInput
	}
	if err != nil {
		return nil, err
	}
	return json.Marshal(result)
}

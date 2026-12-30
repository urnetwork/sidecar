//go:build !ios_extension && !sidecar_http && !js

// What the link to another device's Harness carries more where its one child is a connected harness's subagent
// (harness_subagent_remote.go; DESIGN-MCP.md §51.11), and what the device that runs it holds it to by its own word:
//
//	asker    in the launch's offer, the session that asked and how deep its subagent is. An offer without it is the
//	         ordinary child of a run and changes in nothing; a Harness that doesn't know the member refuses the offer
//	asked    in each completion: the tools started since the last, by name, the outward step that waits, what the run
//	         spent and, at its end, why it ended
//	say      in a subscribe: the session's steers and follow-ups, each approved where it was asked
//
// The receiver believes the caller only for the origin it proved. It refuses an offer whose run is not tainted, one
// deeper than its own SubagentDepthMax, one without a limit on what the run may spend, and a model it can't use here,
// each with its own code; the limit is then held by its own ledger (harness_run_budget.go), and the calls count in its
// own budgets of the agent that asked. All that a session hears of the run is data from another device.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"
)

// Why a subagent did not start on another device, or a steer did not reach it. Format values: the first ones are what
// the other device answers.
const (
	// It refuses the launch: the run that asks, or the right to start agents there, is not one it admits.
	HarnessRemoteSubagentRefused = "refused"
	// The subagent would be deeper than Harness.SubagentDepthMax, here or there.
	HarnessRemoteSubagentDepth = "depth"
	// The device that is to run it can't use the model, or its disclosure is not acknowledged.
	HarnessRemoteSubagentModel      = "model"
	HarnessRemoteSubagentDisclosure = "disclosure"
	// The asking agent's budget has no room, or the offer names no limit.
	HarnessRemoteSubagentBudget = "budget"
	// No device of the person's has the name or id, two have the name, or it is this one's id.
	HarnessRemoteSubagentUnknown = "unknown_device"
	HarnessRemoteSubagentNamed   = "same_name"
	HarnessRemoteSubagentHere    = "this_device"
	// The network's rules don't let this device start agents there; Reason is a RemoteHarnessDeniedBy id.
	HarnessRemoteSubagentDenied = "not_allowed"
	// It doesn't answer.
	HarnessRemoteSubagentOffline = "offline"
	// It ended the link with no answer, as a Harness that doesn't know the offer does.
	HarnessRemoteSubagentOutdated = "outdated"
	// The person, or the network's policy, did not let it leave; Reason is a SidecarRefusal id.
	HarnessRemoteSubagentUnapproved = "not_approved"
	// This very task was let go a moment ago, or is being started by another call: its one use is taken.
	HarnessRemoteSubagentRepeated = "repeated"
	// The asking session has read private or limited content since the start, which the run isn't held to: its text
	// doesn't go there any more.
	HarnessRemoteSubagentMarks = "marks"
	// This device can't reach others now, or could not begin the run's record.
	HarnessRemoteSubagentUnavailable = "unavailable"
)

// The codes the other device may answer. Any other is a refusal.
var harnessAskedCodes = []string{HarnessRemoteSubagentRefused, HarnessRemoteSubagentDepth, HarnessRemoteSubagentModel,
	HarnessRemoteSubagentDisclosure, HarnessRemoteSubagentBudget}

// A subagent that did not start on another device. It wraps nothing, so that no caller takes it for the link's own
// refusal: what happened stays in this device's log.
type HarnessRemoteSubagentError struct {
	Code string
	// more on some codes, an id as well
	Reason string
}

// Names the refusal of a subagent on another device, with its reason where one was given.
func (self *HarnessRemoteSubagentError) Error() string {
	if self.Reason != "" {
		return "a subagent on another device: " + self.Code + " (" + self.Reason + ")"
	}
	return "a subagent on another device: " + self.Code
}

// What a child tells the session that asked for it, between its answers and with the last.
type harnessAskedProgress struct {
	Tools  []string               `json:"tools,omitempty"`
	Prompt *HarnessSubagentPrompt `json:"prompt,omitempty"`
	// what the run has read by now that restricts whoever reads of it
	Marks HarnessMark `json:"marks,omitempty"`
	// why the run ended, with the last alone
	Stop string `json:"stop,omitempty"`
	// what the run spent of its limit so far, with what its open calls hold
	SpentNanoUsd uint64 `json:"spent_nano_usd"`
	// the most its next call may cost, 0 where its model costs nothing
	CallNanoUsd uint64 `json:"call_nano_usd"`
}

// One steer or follow-up on its way to the child.
type harnessAskedSay struct {
	Text     string `json:"text"`
	FollowUp bool   `json:"follow_up,omitempty"`
}

// The subscribe's member for them.
const harnessAskedSayMember = "say"

// A word of the wire's own: lowercase letters and underscores, as every stop reason and kind is.
func harnessAskedWord(word string) bool {
	return word != "" && len(word) <= 64 && strings.Trim(word, "abcdefghijklmnopqrstuvwxyz_") == ""
}

// Answers an offer that asks for a connected harness's subagent with why it is refused, and ends the link with err as
// ever. The ordinary child's offer gets no answer.
func (self *harnessChildOffer) refuse(remote *HarnessRemoteSession, cmd *HarnessRpcCommand, code string, err error) error {
	if self.Asker == nil {
		return err
	}
	var launch *HarnessLaunchError
	if errors.As(err, &launch) {
		switch launch.Code {
		case HarnessLaunchModelRefused:
			code = HarnessRemoteSubagentModel
		case HarnessLaunchDisclosureRequired:
			code = HarnessRemoteSubagentDisclosure
		case HarnessLaunchBudgetLimit:
			code = HarnessRemoteSubagentBudget
		}
	}
	if writeErr := remote.codec.WriteResponse(NewHarnessRpcFailure(cmd.Id, cmd.Type, code)); writeErr != nil {
		return errors.Join(err, writeErr)
	}
	return err
}

// Why the other device did not take a connected harness's subagent, nil where it did, and for the ordinary child,
// whose refusal its caller reads as ever.
func (self *harnessChildOffer) askedRefusal(ctx context.Context, response *HarnessRpcResponse, err error) error {
	switch {
	case self.Asker == nil || err == nil && response.Success:
		return nil
	case ctx.Err() != nil:
		return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentOffline}
	case err == nil && slices.Contains(harnessAskedCodes, response.Error):
		return &HarnessRemoteSubagentError{Code: response.Error}
	case err == nil, errors.Is(err, ErrHarnessRpcRefused):
		return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentRefused}
	}
	return &HarnessRemoteSubagentError{Code: HarnessRemoteSubagentOutdated}
}

// Whether this device's Harness may run a connected harness's subagent that another device offers, "" where it may and
// for the ordinary child: its own depth, a limit it can hold, a run that is tainted by what it proved, and a model of
// this device's own catalog and rules.
func (self *Harness) askedRefusal(ctx context.Context, offer *harnessChildOffer, origin *HarnessOrigin) string {
	asker := offer.Asker
	if asker == nil {
		return ""
	}
	// both go into the run's record as the session's own words for itself
	if DefaultSidecarAgentLabelSettings().Check(asker.Agent) != nil {
		return HarnessRemoteSubagentRefused
	}
	if DefaultSidecarAgentLabelSettings().Check(asker.Harness) != nil {
		asker.Harness = ""
	}
	switch {
	case origin == nil || !origin.Tainted, asker.RunId == nil || *asker.RunId == (Id{}),
		asker.AgentId != nil && *asker.AgentId == (Id{}):
		return HarnessRemoteSubagentRefused
	case asker.Depth < 1 || self.SubagentDepthMax() < asker.Depth:
		return HarnessRemoteSubagentDepth
	case offer.Budget == nil || offer.Budget.RunNanoUsd == 0:
		return HarnessRemoteSubagentBudget
	}
	// the asking run is not in this device's store, whose rule for an unknown run is to refuse: the child's own marks,
	// which the offer names, bind each of its calls
	checked := asker.clone()
	checked.RunId = nil
	var launch *HarnessLaunchError
	if err := self.SubagentModelCheck(ctx, checked, offer.Model); errors.As(err, &launch) && launch.Code == HarnessLaunchDisclosureRequired {
		return HarnessRemoteSubagentDisclosure
	} else if err != nil {
		return HarnessRemoteSubagentModel
	}
	if _, err := self.turnModelEntry(ctx, offer.Model); err != nil {
		return HarnessRemoteSubagentModel
	}
	return ""
}

// A connected harness's subagent on the device that runs it, as its link's one child: nil for the ordinary child, whose
// link takes and tells no more than before.
type harnessAskedChild struct {
	child *harnessAgent
	limit uint64
	// what the session reads of a subagent beside it, read here the same way
	watch *HarnessSubagent
	stop  func()
}

// Watches the child from its start, where a connected harness asked for it.
func (self *harnessAgent) watchAsked(offer *harnessChildOffer) *harnessAskedChild {
	if offer.Asker == nil {
		return nil
	}
	asked := &harnessAskedChild{child: self, limit: offer.Budget.RunNanoUsd,
		watch: &HarnessSubagent{agent: self, clock: self.harness.clock, changed: make(chan struct{})}}
	asked.stop = self.Subscribe(asked.watch.observe)
	return asked
}

// Stops the subagent that was asked for, if there is one.
func (self *harnessAskedChild) close() {
	if self != nil {
		self.stop()
	}
}

// Takes the session's words out of a subscribe, which is then the ordinary child's; false for a command with words where
// none may be, or with malformed ones.
func (self *harnessAskedChild) said(cmd *HarnessRpcCommand) ([]*harnessAskedSay, bool) {
	if self == nil || cmd == nil || cmd.Field(harnessAskedSayMember) == nil {
		// an ordinary child's command with the member is refused for it
		return nil, true
	}
	said := []*harnessAskedSay{}
	if cmd.Type != HarnessRpcManageSubscribe || !cmd.Decode(harnessAskedSayMember, &said) || len(said) == 0 ||
		slices.ContainsFunc(said, func(say *harnessAskedSay) bool { return say == nil || strings.TrimSpace(say.Text) == "" }) {
		return nil, false
	}
	cmd.fields.remove(harnessAskedSayMember)
	return said, true
}

// Hands the session's words to the run, untrusted as its task was. A run that is over takes none, and the completion
// that follows says that it is.
func (self *harnessAskedChild) steer(ctx context.Context, origin *HarnessOrigin, said []*harnessAskedSay) error {
	for _, say := range said {
		if !self.child.Running() {
			return nil
		}
		send := self.child.SteerAs
		if say.FollowUp {
			send = self.child.FollowUpAs
		}
		if err := send(ctx, origin, say.Text); err != nil {
			return err
		}
	}
	return nil
}

// The completion with what the session may hear, given the ordinary child's: one that ended without an answer, which
// ends the ordinary child's link in silence, says why.
func (self *harnessAskedChild) completion(ctx context.Context, completion *harnessChildCompletion, err error) (*harnessChildCompletion, error) {
	child := self.child
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	child.stateLock.Lock()
	running, stop := child.running, child.lastStopReason
	child.stateLock.Unlock()
	if err != nil {
		marks, marksErr := child.run.Marks()
		if running || marksErr != nil {
			return nil, err
		}
		if stop == "" || stop == HarnessStopEnded {
			stop = HarnessStopError
		}
		tainted := child.run.Tainted()
		completion = &harnessChildCompletion{Agent: child.id, Run: child.run.Id(), Ended: true, Marks: marks, Tainted: &tainted,
			Open: child.leavesActs()}
	}
	progress := self.watch.progress()
	completion.Asked = &harnessAskedProgress{Tools: progress.Tools, Prompt: progress.Prompt, Marks: progress.Marks, SpentNanoUsd: child.runCharge()}
	if room, observed := child.observedRunBudgetRoom(); observed {
		completion.Asked.SpentNanoUsd = max(completion.Asked.SpentNanoUsd, self.limit-min(self.limit, room))
	}
	completion.Asked.CallNanoUsd = self.limit
	if entry, err := child.harness.turnModelEntry(ctx, child.currentModel()); err == nil {
		if !harnessRunBudgetBinds(entry.Entry) {
			completion.Asked.CallNanoUsd = 0
		} else if budgets := child.harness.runBudgets; budgets != nil {
			if worst, priced := budgets.WorstCase(entry.Entry); priced {
				completion.Asked.CallNanoUsd = min(worst, self.limit)
			}
		}
	}
	if completion.Ended {
		completion.Asked.Prompt = nil
		if completion.Asked.Stop = stop; !harnessAskedWord(stop) {
			completion.Asked.Stop = HarnessStopError
		}
	}
	return completion, nil
}

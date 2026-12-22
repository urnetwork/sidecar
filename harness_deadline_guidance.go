//go:build !ios_extension && !sidecar_http

// The deadline's advisory text is separate from any grant or confirmation.
// Questions requesting new work can only become offers, never a "yes".
package sidecar

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Strong-model guidance. The same hard limits apply without this paragraph.
const harnessDeadlineGuidance = "This run has a deadline. Fix the first pass in the first plan, with a deadline and a time estimate for each step. Build the thinnest working path first. Keep the checks intact, even when time runs short. Once they pass, improvements and cleanup belong under later. The clock shows your phase. Finish the step in hand and deliver when time is up. Work left over carries forward. Don't ask whether to go on with agreed work: it is agreed, and the Harness answers such a question itself."

// The bench keeps the list of questions these choices come from, and holds this
// rule to it (harnessbench's GoingOnQuestions). Never infer an answer from a
// free-form phrase inside an option's description or preview.
var harnessGoOnChoices = []string{"go on", "continue", "continue with the plan", "continue with the remaining steps", "keep going", "finish the plan"}
var harnessStopChoices = []string{"stop", "stop here", "pause", "pause here", "stop here for now", "next session", "leave the rest for another session", "pick this up next session"}
var harnessLaterOffer = regexp.MustCompile(`(?i)^should i also (.{1,240})\?$`)
var harnessGoingOn = regexp.MustCompile(`(?i)^(?:shall i |should i )?(?:go on|continue|keep going|finish the plan)(?: with (?:the )?(?:plan|remaining steps|agreed work))?(?:,? or (?:stop|pause|leave the rest|pick this up)(?: here)?(?: for now| for another session| next session)?)?\??$`)

// Normalize whitespace only. Additional actions in a question prevent
// a match and go through the normal person-only question path.
func harnessChoiceWords(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSuffix(text, ".")), " "))
}

// HarnessGoingOnQuestion reports whether a question only asks to go on with
// agreed work or to leave it. The wording and every choice have to say so, with
// at least one choice each way, or the question is the person's.
func HarnessGoingOnQuestion(question HarnessQuestion) bool {
	if question.MultiSelect || !harnessGoingOn.MatchString(strings.TrimSpace(question.Question)) {
		return false
	}
	next, stop := false, false
	for _, option := range question.Options {
		words := harnessChoiceWords(option.Label)
		switch {
		case slices.Contains(harnessGoOnChoices, words):
			next = true
		case slices.Contains(harnessStopChoices, words):
			stop = true
		default:
			return false
		}
	}
	return next && stop
}

// Recognize one unambiguous request about the agreed work. No answer
// carries a person-origin message, a chosen option, or approval evidence.
func (self *harnessAgent) deadlineQuestion(questions []HarnessQuestion) *HarnessToolResult {
	if self == nil || len(questions) != 1 || questions[0].MultiSelect {
		return nil
	}
	q := questions[0]
	state := &self.deadline
	state.lock.Lock()
	if state.scope == nil || state.current.Stopped {
		state.lock.Unlock()
		return nil
	}
	if parts := harnessLaterOffer.FindStringSubmatch(strings.TrimSpace(q.Question)); parts != nil {
		if len(state.scope.Later) >= self.harness.workSettings().LaterCount {
			state.lock.Unlock()
			return nil
		}
		item := agentWorkLaterItem{Text: parts[1], Kind: agentWorkIntentOffer, Why: "Outside the agreed first pass"}
		if !slices.Contains(state.scope.Later, item) {
			scope := state.scope.clone()
			scope.Later = append(scope.Later, item)
			state.scope = scope
			reading := state.current
			reading.LaterCount = len(scope.Later)
			self.setDeadlineWithLock(reading, self.harness.clock.Now())
		}
		state.lock.Unlock()
		return &HarnessToolResult{Text: "Noted under later", Trust: HarnessToolTrusted}
	}
	reading := state.current
	state.lock.Unlock()
	if !HarnessGoingOnQuestion(q) {
		return nil
	}
	text := "Go on: the plan is agreed"
	if !reading.Due.IsZero() {
		due := reading.Due
		if zone := self.harness.personZone(); zone != nil {
			due = due.In(zone)
		}
		text += ", due " + due.Format("3:04 pm")
	}
	return &HarnessToolResult{Text: text, Trust: HarnessToolTrusted}
}

// Read the remaining ranked offers on the person's private card. Text
// stays model data even where the Harness supplied the offer marker.
func (self *Harness) LaterItems(agentId, runId Id) ([]string, error) {
	agent, err := self.workAgent(agentId, runId)
	if err != nil {
		return nil, err
	}
	state := &agent.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	var items []string
	if state.scope != nil {
		for _, item := range state.scope.Later {
			items = append(items, fmt.Sprintf("%s · %s", item.Kind, HarnessSanitizeLine(item.Text)))
		}
	}
	return items, nil
}

// Count turns outside all open first-pass keys. Never turn a path, command
// or step description supplied by the model into trusted steering text.
func (self *harnessAgent) observeDeadlineDrift(message *HarnessPiMessage) {
	if message == nil || self.weakHarness() {
		return
	}
	plan := self.remainingPass()
	if len(plan.Steps) == 0 {
		return
	}
	keys := []HarnessToolKey{}
	checks := false
	for _, step := range plan.Steps {
		for _, name := range step.Makes {
			keys = append(keys, harnessWorkspaceKey(name, true))
		}
		checks = checks || harnessCheckStep.MatchString(step.Title)
	}
	considered, within := false, false
	for _, call := range message.ToolCalls() {
		switch call.Name {
		case AgentToolWorkPlan, AgentToolWorkItems, HarnessToolAskPerson:
			within = true
		case "write", "edit", "apply_patch", "read", "grep", "find", "ls", "bash":
			var in struct {
				Path    string `json:"path"`
				Command string `json:"command"`
			}
			if json.Unmarshal(call.Arguments, &in) != nil {
				continue
			}
			considered = true
			if in.Path != "" {
				_, ok := harnessCallsConflict(keys, []HarnessToolKey{harnessFileKey(in.Path, false)})
				within = within || ok
			}
			if in.Command != "" {
				if checks && harnessCheckStep.MatchString(in.Command) {
					within = true
				}
				for _, key := range keys {
					if key.Name != "" && strings.Contains(in.Command, key.Name) {
						within = true
					}
				}
			}
		}
	}
	state := &self.deadline
	state.lock.Lock()
	defer state.lock.Unlock()
	if !state.current.FirstReady.IsZero() || state.scope == nil {
		return
	}
	if within || !considered {
		state.drift = 0
		state.driftWarned = false
		return
	}
	if !state.driftWarned {
		state.drift++
	}
	state.nextStep = plan.Steps[0].Id
}

// A skeleton is working only when all its steps have independently passed.
func (self *harnessAgent) checkSkeleton(steps []AgentWorkStep, at time.Time) {
	found := false
	for _, step := range steps {
		if !step.Skeleton {
			continue
		}
		found = true
		if !self.delivery.passed[step.Id] {
			return
		}
	}
	if !found {
		return
	}
	state := &self.deadline
	state.lock.Lock()
	if state.skeleton {
		state.lock.Unlock()
		return
	}
	state.skeleton = true
	state.lock.Unlock()
	// No result travels with it, so an older terminal never reads it as the
	// delivered first pass.
	event := newHarnessEventOf(HarnessEventFirstPass, "at", at)
	event.SetField("stage", HarnessFirstPassSkeleton)
	event.SetField("run", self.run.Id())
	self.emitClockEvent(event)
}

//go:build !ios_extension && !sidecar_http

// Plan first (§33.11) is an execution boundary. Only a person answering
// the harness's select request can end it. A model, a tool and a quoted
// message saying Go cannot change the boundary.
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// The prompt remains read-only until its plan is accepted.
const HarnessStopPlanPending = "plan_pending"

// Every path, including the weak harness's command dispatcher, checks the
// effective tier before approvals and execution.
var errHarnessPlanning = errors.New("planning is read-only. Report the plan with work_plan and wait for Go")

// Set by the owner of the turn and observed by the turn's tool batch.
type harnessPlanning struct {
	required bool
	revision uint64
	reminded bool
}

// The last accepted plan as a compact card. Intent and titles are model
// output. The select choices are separate native fields.
func (self *harnessAgent) currentPlan() (uint64, string) {
	work := &self.run.work
	work.stateLock.Lock()
	defer work.stateLock.Unlock()
	current := work.current
	if current == nil {
		return work.revision, ""
	}
	var card strings.Builder
	fmt.Fprintln(&card, current.goal)
	if intent := current.intent; intent != nil {
		fmt.Fprintf(&card, "Request\n%s\nDone when\n%s\n", intent.Ask, intent.Done)
		for _, ask := range intent.Asks {
			if ask.Answered == "" {
				fmt.Fprintf(&card, "Open request · %s\n", ask.Text)
			} else {
				fmt.Fprintf(&card, "Claimed answer · %s · %s\n", ask.Text, ask.Answered)
			}
		}
		for _, also := range intent.Also {
			fmt.Fprintf(&card, "%s · %s\n", also.Kind, also.Text)
		}
		for _, item := range intent.Unclear {
			fmt.Fprintf(&card, "%s · %s%s\n", item.Text, item.Default, item.Question)
		}
	}
	for _, row := range current.steps {
		fmt.Fprintf(&card, "%s · %s\n", row.step.Id, row.step.Title)
	}
	return work.revision, HarnessSanitize(card.String())
}

// A start or revision stays read-only across all calls in the same batch.
func (self *harnessAgent) beginPlan(ctx context.Context, messages *[]*HarnessPiMessage) error {
	revision, _ := self.currentPlan()
	self.planning = harnessPlanning{required: true, revision: revision}
	return self.steerAmplifier(ctx, nil, "Plan first. Read what you need and report work_plan with the intent and steps. Wait for Go before writing.", messages)
}

// Review only a newly accepted work_plan. An absent person, a declined
// card or a disconnected terminal stops before anything can be written.
func (self *harnessAgent) reviewPlan(ctx context.Context, final bool, messages *[]*HarnessPiMessage) *harnessRunEnd {
	stop := &harnessRunEnd{stopReason: HarnessStopPlanPending, errorMessage: "Waiting for the person to approve a plan."}
	revision, card := self.currentPlan()
	if revision <= self.planning.revision || card == "" {
		if !final {
			return nil
		}
		if self.planning.reminded {
			return stop
		}
		self.planning.reminded = true
		if err := self.steerAmplifier(ctx, nil, errHarnessPlanning.Error(), messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
		return nil
	}
	choice, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiSelect, Title: "Review the plan\n" + card, Options: []string{"Go", "Steer", "Stop"}})
	if err != nil || choice == nil || choice.Cancelled || choice.Value == nil {
		return stop
	}
	switch *choice.Value {
	case "Go":
		// A late answer authorizes exactly the revision displayed. A replacement
		// or a cleared plan remains read-only until it has its own review.
		if latest, _ := self.currentPlan(); latest != revision {
			return &harnessRunEnd{stopReason: HarnessStopPlanPending, errorMessage: "The plan changed while waiting for approval. Review the new plan before continuing."}
		}
		if err := self.steerAmplifier(ctx, nil, "The person selected Go. Follow the approved plan. All ordinary permissions and approval checks still apply.", messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
		self.planning = harnessPlanning{}
	case "Steer":
		answer, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{Method: HarnessUiInput, Title: "How should the plan change?"})
		if err != nil || answer == nil || answer.Cancelled || answer.Value == nil || strings.TrimSpace(*answer.Value) == "" {
			return stop
		}
		item := &harnessQueued{text: *answer.Value, origin: HarnessPersonOrigin()}
		if err := self.deliver(ctx, []*harnessQueued{item}, messages, false); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
		if err := self.beginPlan(ctx, messages); err != nil {
			return &harnessRunEnd{stopReason: HarnessStopError, errorMessage: err.Error()}
		}
	default:
		return stop
	}
	return nil
}

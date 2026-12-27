//go:build !ios_extension && !sidecar_http

// A personal choice is bound to the program, agent and model in its signed
// record (§30.11, QD-2035). Archive metadata, a parent's choice, a trust
// edit and a generic confirmation cannot create one.
package sidecar

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

// A save needs a new choice. The caller can display ProgramPlanChoices
// and submit only the choices the person confirmed.
var ErrProgramPlanChoice = errors.New("choose this personal model for this program")

// The agent and the exact model to ask about on a derived program's save.
type ProgramPlanChoice struct {
	Agent string `json:"agent"`
	Model string `json:"model"`
}

// Recognize a personal model in the editor even on a device where the
// provider is unavailable. A caller must still ask before the new save.
func (self *ProgramAgent) programEditorPlan() bool {
	return self != nil && ProgramPlanModel(self.Spec.Model)
}

// Snapshot only what the person chose on the editor's confirmation page.
// The store checks the exact names and models against the new definition.
func (self *ProgramPutArgs) programEditorSelections(choices map[string]string) {
	self.PlanModels = maps.Clone(choices)
}

// The personal models a new save needs the person to choose explicitly.
// A caller must never turn the list itself into an affirmative response.
func ProgramPlanChoices(program *Program) []ProgramPlanChoice {
	var choices []ProgramPlanChoice
	if program != nil {
		for _, agent := range program.Agents {
			if agent.programEditorPlan() {
				choices = append(choices, ProgramPlanChoice{Agent: agent.Spec.Name, Model: agent.Spec.Model})
			}
		}
	}
	return choices
}

// Only an unchanged, verified predecessor from the same program can supply
// a previous selection. Input markers are always discarded before writing.
func programPlanSelections(program *Program, previous *Program, source RecordSource, selected map[string]string) error {
	matched := 0
	program.Agents = slices.Clone(program.Agents)
	for i := range program.Agents {
		agent := &program.Agents[i]
		agent.planModelPicked = false
		name, model := agent.Spec.Name, agent.Spec.Model
		if !ProgramPlanModel(model) {
			continue
		}
		if source == RecordSourceObserved {
			continue
		}
		if source != RecordSourceApprover {
			return ErrProgramPlanChoice
		}
		if chosen, ok := selected[name]; ok {
			if chosen != model {
				return ErrProgramPlanChoice
			}
			agent.planModelPicked = true
			matched++
			continue
		}
		if previous != nil && previous.Id == program.Id && previous.Kind == program.Kind {
			agent.planModelPicked = slices.ContainsFunc(previous.Agents, func(old ProgramAgent) bool {
				return old.planModelPicked && old.Spec.Name == name && old.Spec.Model == model
			})
		}
		if !agent.planModelPicked {
			return fmt.Errorf("%w: %s, %s", ErrProgramPlanChoice, HarnessSanitizeLine(name), HarnessSanitizeLine(model))
		}
	}
	if matched != len(selected) {
		return ErrProgramPlanChoice
	}
	return nil
}

// A legacy or observed definition stays readable. Neither can run on a
// personal plan until a person picks the model for this exact agent.
func checkProgramPlans(program *Program) error {
	if program == nil {
		return ErrProgramInvalid
	}
	for _, agent := range program.Agents {
		if ProgramPlanModel(agent.Spec.Model) != agent.planModelPicked {
			return &ProgramRunRefusedError{Code: ProgramRunRefusedModel, Agent: agent.Spec.Name, Message: ErrProgramPlanChoice.Error(), Err: ErrProgramPlanChoice}
		}
	}
	return nil
}

// Keep provider diagnostics, credentials and prompts out of notices.
var (
	ErrScheduledPlanLimit = errors.New("This scheduled run stopped because your plan reached its limit. Review your plan before running it again.")
	ErrScheduledPlanEnded = errors.New("This scheduled run stopped because the plan login or model is unavailable. Check your plan or choose another model.")
	ErrScheduledKeyLimit  = errors.New("This scheduled run stopped because your provider key reached its limit. Review the key before running it again.")
	ErrScheduledKeyEnded  = errors.New("This scheduled run stopped because your provider key or its model can't be used. Check the key or choose another model.")
	// A plan's company asks for the person's consent before work that nobody started (plan_work.go).
	ErrScheduledPlanBackground = errors.New("A scheduled run uses your plan only after you allow it in Plans. Allow it there, then run it again.")
	// An unattended run spends only up to an amount the person set (DESIGN-THIRD-PASS §56.10).
	ErrScheduledKeyUnbounded = errors.New("A scheduled run on a provider key needs a monthly limit on the key and a price for the model. Set both, then run it again.")
	// Nothing for the person to change: the next time may find it.
	ErrScheduledModelAway = errors.New("This scheduled run stopped because its model couldn't be reached.")
)

// Each such refusal ends the run, and programScheduleReasonOf says whether the
// schedule pauses with it. A manual prompt may offer alternatives. An unattended
// run never waits or switches billing, and tries again only what surely cost
// nothing (callWithRecovery). Nil for a failure that says nothing of the plan or
// the key, which ends as any model's does.
func scheduledPlanError(model string, err error) error {
	if err == nil || !ProgramPlanModel(model) || programScheduleModelAway(err) {
		return nil
	}
	if programKeyModel(model) {
		return scheduledKeyError(err)
	}
	failure := &InferError{}
	if errors.As(err, &failure) {
		switch failure.Code {
		case InferErrorPlanLimit:
			return ErrScheduledPlanLimit
		case InferErrorPlanNotAllowed, InferErrorModelRefused:
			if failure.Reason == planBackgroundReason {
				return ErrScheduledPlanBackground
			}
			return ErrScheduledPlanEnded
		}
	}
	if errors.Is(err, ErrPlanNotConnected) {
		return ErrScheduledPlanEnded
	}
	return nil
}

// The same of a run on one of the person's provider keys: nil for a failure that says nothing of the key, which ends as
// any model's does.
func scheduledKeyError(err error) error {
	for _, own := range []error{ErrScheduledKeyLimit, ErrScheduledKeyEnded, ErrScheduledKeyUnbounded} {
		if errors.Is(err, own) {
			return own
		}
	}
	failure := &InferError{}
	if !errors.As(err, &failure) {
		return nil
	}
	switch failure.Code {
	case InferErrorKeyLimit:
		if programScheduleReasonLasts(programScheduleInferReason(failure)) {
			return ErrScheduledKeyEnded
		}
		return ErrScheduledKeyLimit
	case InferErrorKeyRefused, InferErrorKeyRegion, InferErrorModelUnavailable:
		return ErrScheduledKeyEnded
	case InferErrorModelRefused:
		if failure.Reason == inferRefusedRuleKeyPriceUnknown || failure.Reason == inferRefusedRuleKeyNoLimit {
			return ErrScheduledKeyUnbounded
		}
		return ErrScheduledKeyEnded
	}
	return nil
}

// Frozen for the entry agent and every descendant. An empty map means
// the program has no authority to switch any call to a personal plan.
func programPlanModels(program *Program) map[string]string {
	models := map[string]string{}
	for _, agent := range program.Agents {
		if agent.planModelPicked {
			models[agent.Spec.Name] = agent.Spec.Model
		}
	}
	return models
}

// Set the terminal reason before the generic end-of-agent callback. The
// schedule watch reports this reason to the person once, then stops.
func (self *programScheduledRun) stopPlan(model string, failure error) error {
	if self == nil {
		return nil
	}
	stop := scheduledPlanError(model, failure)
	if stop == nil {
		return nil
	}
	life := &self.life
	life.stateLock.Lock()
	defer life.stateLock.Unlock()
	if life.outcome == nil {
		life.outcome = stop
	}
	select {
	case life.changed <- struct{}{}:
	default:
	}
	return stop
}

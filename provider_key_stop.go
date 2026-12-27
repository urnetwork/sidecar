//go:build !ios_extension && !sidecar_http

// A run on one of the person's provider keys in the Harness (DESIGN-THIRD-PASS §56.5, §56.7; R-OWN-5, R-OWN-6): what it
// asks where the key stops, and which child may run on a key.
//
// A key that stops is never replaced by anything on its own. The run asks whether to go on, once the person has raised
// the limit or typed another key, or to take a local model, or a paid one whose price is shown. Until they answer
// nothing is sent and nothing costs anything. Where nobody is at the run it ends with the reason.
//
// An agent may start a child on a key's model only where the person picked that model for the parent's own run, or wrote
// the key into the models key's allow. In a program the person's pick for that agent decides instead (program_plan.go).

package sidecar

import (
	"context"
	"slices"
	"strings"
)

// Whether failure ended a run because its key can't be used until the person acts.
func providerKeyStopped(failure *InferError) bool {
	return failure != nil && (failure.Code == InferErrorKeyLimit || failure.Code == InferErrorKeyRefused)
}

// Asks the person how to go on: see the file header. True to call again, else the run's end.
func (self *harnessAgent) providerKeyChoice(ctx context.Context, failure *InferError) (bool, *harnessRunEnd) {
	stop := &harnessRunEnd{stopReason: HarnessStopError, errorMessage: failure.Error(), cause: failure}
	message := failure.Message
	if failure.MaybeCharged() {
		// the provider's word came inside an answer that it had begun
		message += " " + HarnessUiMaybeChargedText
		stop.errorMessage += ". " + HarnessUiMaybeChargedText
	}
	if !self.harness.ui.Attached(self.run.Id()) {
		return false, stop
	}
	for {
		response, err := self.harness.ui.Ask(ctx, self.run.Id(), self.id, &HarnessUiRequest{waitRow: "K-17",
			Method:  HarnessUiSelect,
			Title:   "Provider key",
			Message: message,
			Options: []string{HarnessFailureRetry, HarnessFailureLocal, PlanLimitPaid},
			Purpose: HarnessUiPurposeProviderKey,
			Facts: &HarnessUiFacts{Model: failure.Model, Code: failure.Code, Reason: failure.Reason, ResetAtMs: failure.RetryAtMs,
				ProviderText: failure.ProviderText, MaybeCharged: failure.MaybeCharged()},
		})
		if ctx.Err() != nil {
			return false, self.aborted()
		}
		if err != nil || response.Cancelled || response.Value == nil {
			return false, stop
		}
		switch *response.Value {
		case HarnessFailureRetry:
			return true, nil
		case HarnessFailureLocal:
			if self.pickLocal(ctx) == nil {
				return true, nil
			}
		case PlanLimitPaid:
			if picked, _ := self.pickPaidPlanAlternative(ctx); picked {
				return true, nil
			}
			if ctx.Err() != nil {
				return false, self.aborted()
			}
		default:
			return false, stop
		}
	}
}

// Whether a child of parent may run on model, one of a provider key's, outside a program: see the file header.
func (self *Harness) childMayUseKey(ctx context.Context, parent *harnessAgent, model string) bool {
	if parent == nil || !programKeyModel(model) || parent.programPlans != nil || parent.spec.Program != nil {
		return false
	}
	asked, err := self.modelEntry(ctx, model)
	if err != nil || asked.Entry.key == nil {
		return false
	}
	if current, err := self.modelEntry(ctx, parent.currentModel()); err == nil && current.Entry.key != nil && *current.Entry.key == *asked.Entry.key {
		return true
	}
	router := self.turnRouter()
	if router == nil {
		return false
	}
	checker, _ := router.checker.(*inferSourceChecker)
	if checker == nil || checker.sources == nil || checker.sources.ModelsKey == nil {
		return false
	}
	read, err := checker.sources.ModelsKey.ModelsKey(ctx)
	if err != nil || read == nil || read.Unreadable || read.Key == nil {
		return false
	}
	return providerKeyModelListed(read.Key.Allow, asked.Name)
}

// Whether allow names the key that name is on, and lets name through. A glob for every model says nothing of a key.
func providerKeyModelListed(allow []string, name string) bool {
	slug, _, _ := strings.Cut(name, "-")
	return slices.ContainsFunc(allow, func(glob string) bool {
		return strings.HasPrefix(glob, slug+"-") && harnessModelsGlobMatch(glob, name)
	})
}

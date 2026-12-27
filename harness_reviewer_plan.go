//go:build !ios_extension && !sidecar_http

// A private plan login can supply a reviewer only to its own member.
// No generic picker, mentor, program grant or wire input supplies proof.
package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
)

// Only the private member settings can persist a named plan binding.
// Other choices retain their exact earlier encoding and validation.
func (self *harnessReviewChoice) valid() bool {
	if self == nil {
		return false
	}
	choice, receipt := self.Reviewer, self.Disclosure
	if !ProgramPlanModel(choice.Model) {
		return self.PlanBinding == "" && harnessReviewChoiceValid(&choice, receipt)
	}
	name, err := InferParseModelName(choice.Model, DefaultInferSettings())
	if err != nil || name.IsAlias() || name.String() != choice.Model || !planLoginIdKnown(name.Provider) || !choice.On ||
		receipt == nil || receipt.Model != choice.Model || receipt.Id != PlanDisclosureId(name.Provider) || receipt.Label != string(ComputeLabelNone) || receipt.Version == 0 {
		return false
	}
	raw, err := hex.DecodeString(self.PlanBinding)
	return err == nil && len(raw) == sha256.Size && hex.EncodeToString(raw) == self.PlanBinding
}

// A missing plan witness means unknown family. Never infer independence
// from a model's spelling. Only the comparison gets a temporary copy.
func harnessReviewWorker(selection *InferCatalogResolution, policy *ComputePolicy) *InferCatalogResolution {
	if selection.Entry.Kind != InferCatalogKindPlan {
		return selection
	}
	copy := *selection
	copy.Entry = selection.Entry.clone()
	copy.Entry.Family, _ = selection.Entry.planReviewFamily(policy)
	return &copy
}

// A plan's row proves no login, though the release's table may vouch for its
// name. Only a verified active login's single-model row may be ranked for the
// private review task.
func harnessReviewPlanRow(row *InferPickerRow, task PickerTask) bool {
	return row != nil && row.Worker != nil && row.Worker.Kind == InferCatalogKindPlan && planLoginIdKnown(row.Worker.Provider) &&
		row.Worker.Attached == nil && row.Worker.Unavailable == "" && row.Mentor == nil && !row.WholeTask && row.Disabled == "" &&
		row.Tag.Task == task && !row.Tag.Disabled
}

// An automatic plan review can only reuse the worker's own private
// recipient. A mentor or another login at that company gives no consent.
func harnessReviewSameLogin(workers []*InferCatalogResolution, selection *InferCatalogResolution) bool {
	target := selection.Entry.plan
	return target != nil && target.path != nil && target.repoId != (Id{}) && slices.ContainsFunc(workers, func(worker *InferCatalogResolution) bool {
		entry := worker.Entry
		return entry.Kind == InferCatalogKindPlan && entry.Provider == selection.Entry.Provider && entry.Family != "" &&
			entry.plan != nil && entry.plan.repoId == target.repoId && entry.plan.path == target.path && entry.plan.version == target.version
	})
}

// No card or event carries the login identity. An outstanding action
// keeps this private snapshot through its own waits.
type harnessReviewPlan struct {
	model  *InferCatalogResolution
	choice harnessReviewChoice
}

// A saved preference, login or grant can change while a check is waiting.
// Check the exact current row and run marks again without asking for grants.
func (self *harnessReviewPlan) current(ctx context.Context, agent *harnessAgent) bool {
	if self == nil {
		return true
	}
	if self.model == nil || self.model.Entry == nil || agent == nil || agent.spec == nil || agent.run == nil || agent.harness == nil || agent.harness.router == nil || ctx.Err() != nil || agent.reviewStart.program || agent.reviewStart.schedule != "" || agent.reviewStart.standing != nil {
		return false
	}
	member, ok := agent.harness.network.(*harnessSidecarNetwork)
	if !ok || member == nil || member.sidecar == nil {
		return false
	}
	choice, err := agent.reviewChoice(ctx)
	if err != nil || choice == nil || choice.Reviewer != self.choice.Reviewer || choice.PlanBinding != self.choice.PlanBinding {
		return false
	}
	current, err := agent.harness.modelEntry(ctx, self.model.Name)
	if err != nil || current == nil || current.Entry == nil || !inferModelSelectionMatches(self.model, current) {
		return false
	}
	family, binding := current.Entry.planReviewFamily(member.sidecar.inferCurrentPolicy())
	if family == "" || binding == "" {
		return false
	}
	if choice.Reviewer.Model != "auto" {
		if choice.PlanBinding != binding || choice.Disclosure == nil || self.choice.Disclosure == nil ||
			*choice.Disclosure != *self.choice.Disclosure || !harnessReviewDisclosed(member.sidecar, current, choice.Disclosure) {
			return false
		}
	} else {
		worker, err := agent.harness.modelEntry(ctx, agent.currentModel())
		if err != nil || !harnessReviewSameLogin([]*InferCatalogResolution{harnessReviewWorker(worker, member.sidecar.inferCurrentPolicy())}, current) {
			return false
		}
	}
	check := &InferRequest{Model: current.Name}
	agent.run.bindInferRequest(check)
	return agent.harness.router.Check(inferCheckWithoutAsking(ctx), check) == nil && ctx.Err() == nil
}

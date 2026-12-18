// Settled direct usage and decisions. Only successful transitions reach the
// counters. A provider's free-text model never becomes a label.
package controller

import (
	"context"

	operator "github.com/urnetwork/operator-core"
	"github.com/urnetwork/sidecar/model"
)

// A host without a verified audience sends no network-wide fallback.
func computeHintOverrun(env operator.Env, ctx context.Context, networkId operator.Id, memberId *operator.Id) {
	if notifier, ok := ComputeRegisteredNotifier().(interface {
		HintOverrun(operator.Env, context.Context, operator.Id, *operator.Id) error
	}); ok {
		_ = notifier.HintOverrun(env, ctx, networkId, memberId)
	}
}

// A post-commit notification carries no call details. A lost wake is recoverable
// from the same provider view read on refresh.
func computeDirectSettled(env operator.Env, ctx context.Context, op *model.ComputeOp, change model.ComputeOverrunChange) {
	if change.Paused {
		// A projection failure never rolls back a committed charge.
		_ = model.ComputeOverrunProject(env, ctx, op.NetworkId, op.Provider, change.Revision, true)
	}
	if change.Notify {
		computeHintOverrun(env, ctx, op.NetworkId, op.MemberId)
	}
	provider, ok := model.ComputeDirectProviderSlug(op.Provider)
	if !ok {
		return
	}
	metrics, err := env.Metrics()
	if err != nil || metrics == nil {
		return
	}
	served := "other"
	if op.CatalogId != nil {
		served = *op.CatalogId
	}
	if op.Outcome.ServedId != "" {
		served = op.Outcome.ServedId
		metrics.Counter("urnetwork_compute_direct_mismatches_total", "Direct calls that served a different model.", "provider", "model").Add(1, provider, served)
	}
	metrics.Counter("urnetwork_compute_direct_settled_total", "Direct calls settled with a charge.", "provider", "model").Add(1, provider, served)
	if overrun := model.ComputeOpOverrunNanoUsd(op); overrun > 0 {
		metrics.Counter("urnetwork_compute_direct_overruns_total", "Direct calls charged past their budget reservations.", "provider", "model").Add(1, provider, served)
		metrics.Counter("urnetwork_compute_direct_overrun_nano_usd_total", "Amount past direct calls' budget reservations in nano-USD.", "provider", "model").Add(float64(overrun), provider, served)
	}
	if change.Paused {
		computeOverrunAnswerCount(env, provider, "pause")
	}
}

// One answer, once per revision, and one pause per unanswered question.
func computeOverrunAnswerCount(env operator.Env, provider string, answer string) {
	if metrics, err := env.Metrics(); err == nil && metrics != nil {
		metrics.Counter("urnetwork_compute_direct_overrun_answers_total", "Direct overrun answers and automatic pauses.", "provider", "answer").Add(1, provider, answer)
	}
}

// Records a decision, then wakes devices only when the state's revision changed.
func ComputeAnswerOverrun(env operator.Env, ctx context.Context, decision *model.ComputeOverrunDecision) error {
	if decision == nil {
		return model.ErrComputeOverrunConflict
	}
	provider, ok := model.ComputeDirectProviderSlug(decision.Provider)
	if !ok {
		return model.ErrComputeOverrunConflict
	}
	changed, err := model.ComputeAnswerOverrun(env, ctx, decision)
	if err == nil {
		_ = model.ComputeOverrunProject(env, ctx, decision.NetworkId, decision.Provider, decision.Revision+1, false)
	}
	if changed {
		computeOverrunAnswerCount(env, provider, decision.Answer)
		computeHintDevices(env, ctx, decision.NetworkId)
	}
	return err
}

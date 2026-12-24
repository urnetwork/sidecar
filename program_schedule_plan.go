//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// A schedule's plan arm (§30.11). The host checks the signed agent
// selection separately. A successful preflight never reserves money,
// changes a model, or substitutes an online machine for this one.
package sidecar

import (
	"context"
	"strings"
)

// Called by the daemon's schedule host for reserved provider prefixes.
// An unrecognized plan, including an unavailable managed machine, fails
// closed. Managed tasks never pass through an inference route.
func (self *Sidecar) checkProgramScheduledPlan(ctx context.Context, model ProgramScheduledModel) error {
	if !ProgramPlanModel(model.Model) || self == nil || ctx.Err() != nil {
		return ErrScheduledPlanEnded
	}
	provider, _, _ := strings.Cut(model.Model, "-")
	if !planLoginIdKnown(provider) {
		return ErrScheduledPlanEnded
	}
	router, err := self.InferRouter()
	if err != nil {
		return ErrScheduledPlanEnded
	}
	store, err := self.PlanStore()
	if err != nil {
		return ErrScheduledPlanEnded
	}
	return checkScheduledPlanCopy(ctx, model, provider, router.Check, store)
}

// Current signed policy, account, disclosures, model list and limits,
// then this device's ability to open a copy in its own right. No token
// crosses into the schedule, its errors or its notifications.
func checkScheduledPlanCopy(ctx context.Context, model ProgramScheduledModel, provider string, check func(context.Context, *InferRequest) error, store *PlanStore) error {
	if err := check(ctx, &InferRequest{Model: model.Model}); err != nil {
		if scheduledPlanError(model.Model, err) == ErrScheduledPlanLimit {
			return ErrScheduledPlanLimit
		}
		return ErrScheduledPlanEnded
	}
	opened, err := store.Open(ctx, provider)
	if err != nil {
		return ErrScheduledPlanEnded
	}
	opened.Clear()
	return nil
}

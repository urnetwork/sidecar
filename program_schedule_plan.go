//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// A schedule's plan arm (§30.11). The host checks the signed agent
// selection separately. A successful preflight never reserves money,
// changes a model, or substitutes an online machine for this one.
package sidecar

import (
	"context"
	"slices"
	"strings"
)

// Called by the daemon's schedule host for reserved provider prefixes.
// An unrecognized plan, including an unavailable managed machine, fails
// closed. Managed tasks never pass through an inference route.
func (self *Sidecar) checkProgramScheduledPlan(ctx context.Context, model ProgramScheduledModel) error {
	if !ProgramPlanModel(model.Model) || self == nil || ctx.Err() != nil {
		return ErrScheduledPlanEnded
	}
	if programKeyModel(model.Model) {
		return self.checkProgramScheduledKey(ctx, model)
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

// Current signed policy, account, disclosures, model list, limits and the person's consent to work nobody started,
// then this device's ability to open the login. No token
// crosses into the schedule, its errors or its notifications.
func checkScheduledPlanCopy(ctx context.Context, model ProgramScheduledModel, provider string, check func(context.Context, *InferRequest) error, store *PlanStore) error {
	if err := check(ctx, &InferRequest{Model: model.Model, planWork: &planWork{background: true}}); err != nil {
		if stop := scheduledPlanError(model.Model, err); stop == ErrScheduledPlanLimit || stop == ErrScheduledPlanBackground {
			return stop
		}
		if programScheduleModelAway(err) {
			return ErrScheduledModelAway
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

// The same for a model on one of the person's provider keys.
func (self *Sidecar) checkProgramScheduledKey(ctx context.Context, model ProgramScheduledModel) error {
	router, err := self.InferRouter()
	if err != nil {
		return ErrScheduledKeyEnded
	}
	store, err := self.ProviderKeyStore()
	if err != nil {
		return ErrScheduledKeyEnded
	}
	return checkScheduledKeyCopy(ctx, model, router.Check, store)
}

// A person set both a limit and a price before nobody watches (DESIGN-THIRD-PASS §56.10), then the router's own check,
// then this device's ability to open the key.
func checkScheduledKeyCopy(ctx context.Context, model ProgramScheduledModel, check func(context.Context, *InferRequest) error, store *ProviderKeyStore) error {
	name, err := InferParseModelName(model.Model, DefaultInferSettings())
	if err != nil {
		return ErrScheduledKeyEnded
	}
	entry, err := store.Get(ctx, name.Provider)
	if err != nil || entry.Usable() != nil {
		return ErrScheduledKeyEnded
	}
	picked := slices.IndexFunc(entry.Choices.Models, func(picked *ProviderKeyModel) bool { return picked.Name == name.Model })
	if picked < 0 {
		return ErrScheduledKeyEnded
	}
	if entry.Choices.NoLimit || entry.Choices.Models[picked].Price == nil {
		return ErrScheduledKeyUnbounded
	}
	if err := check(ctx, &InferRequest{Model: model.Model}); err != nil {
		if programScheduleModelAway(err) {
			return ErrScheduledModelAway
		}
		if stop := scheduledKeyError(err); stop != nil {
			return stop
		}
		return ErrScheduledKeyEnded
	}
	opened, err := store.Open(ctx, entry.RepoId, false)
	if err != nil {
		return ErrScheduledKeyEnded
	}
	opened.Clear()
	return nil
}

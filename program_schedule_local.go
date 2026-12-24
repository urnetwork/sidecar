//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The host checks the approved model on the device that runs it.
// A schedule cannot switch to a different machine, account or model.

package sidecar

import (
	"context"
	"strings"
)

// Hosts the schedules of the network this Sidecar is enrolled in, for an
// app that runs it itself with no daemon (§18.4; owner decision 1227), until
// the answer is called or the Sidecar closes. Refused before its config
// follower runs.
func (self *Sidecar) HostLocalProgramSchedules() (func(), error) {
	if self == nil || self.ctx == nil {
		return nil, ErrProgramScheduleRefused
	}
	identity := self.Identity()
	if identity == nil {
		return nil, ErrProgramScheduleRefused
	}
	return self.hostProgramSchedules(self.ctx, identity.NetworkId, self.localProgramScheduleHost(), func() bool { return !self.isClosed() })
}

// Notify the local UI without passing an opaque error, any model text or
// the signed terms. Views read the runner's committed outcomes themselves.
func (self *Sidecar) localProgramScheduleHost() *ProgramScheduleHost {
	return &ProgramScheduleHost{
		CheckModel: self.checkProgramScheduledModel,
		Report: func(ProgramScheduleNotice) {
			if standing, err := self.ProgramStanding(); err == nil && standing != nil {
				for _, changed := range standing.notices.Get() {
					changed()
				}
			}
		},
	}
}

// The scheduler supplies both the selected model and the claim. Check
// the current label before using the exact approved disclosure, then
// let the receiving Harness repeat its own model and tool checks.
func (self *Sidecar) checkProgramScheduledModel(ctx context.Context, model ProgramScheduledModel) error {
	origin, _ := ctx.Value(approvalScheduleContextKey{}).(*programScheduledRun)
	if self == nil || ctx.Err() != nil || origin == nil || origin.runner != self || model.Model == "" ||
		origin.models[model.Agent] != model.Model || origin.program != model.ProgramId || origin.schedule != model.ScheduleId ||
		origin.approval != model.ApprovalId || origin.root != model.RunId {
		return ErrProgramScheduleRefused
	}
	standing, err := self.ProgramStanding()
	if err != nil || standing == nil || standing.models == nil {
		return ErrProgramScheduleRefused
	}
	current, err := standing.models.StandingModel(model.Model)
	if err != nil || current == nil || current.Label == "" || string(current.Label) != model.Label {
		return ErrProgramScheduleRefused
	}
	ctx = origin.modelContext(ctx, model.Model)
	provider, _, _ := strings.Cut(model.Model, "-")
	switch provider {
	case "chatgpt", "grok", "google":
		return self.checkProgramScheduledPlan(ctx, model)
	}
	router, err := self.InferRouter()
	if err != nil || router == nil {
		return ErrProgramScheduleRefused
	}
	return router.Check(ctx, &InferRequest{Model: model.Model})
}

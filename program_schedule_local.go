//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || macos || (darwin && !ios)) && !ios_extension && !sidecar_http

// The host checks the approved model on the device that runs it.
// A schedule cannot switch to a different machine, account or model.

package sidecar

import (
	"context"
	"errors"
	"fmt"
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
// The person is told of a schedule's failure or pause as of a program's finish.
func (self *Sidecar) localProgramScheduleHost() *ProgramScheduleHost {
	return &ProgramScheduleHost{
		CheckModel: self.checkProgramScheduledModel,
		Report: func(notice ProgramScheduleNotice) {
			if words := programScheduleRefusalWords(notice); words != "" {
				// the list holds outcomes alone, and a refused occurrence has none, so its reason is only here
				self.log.Warningf("[programs]schedule %s starts no run: %s", notice.ScheduleId, words)
			}
			if notice.Tell != "" {
				finishes, err := self.ProgramFinishNotifier()
				if err == nil {
					err = finishes.TellSchedule(notice.ProgramId, notice.Result.RunId, notice.Tell)
				}
				if err != nil {
					self.log.Warningf("[programs]a schedule's failure was not told: %v", err)
				}
			}
			if standing, err := self.ProgramStanding(); err == nil && standing != nil {
				for _, changed := range standing.notices.Get() {
					changed()
				}
			}
		},
	}
}

// Why a schedule's timer started nothing, in words of our own, since an error may hold more than a log may. Empty for a
// notice that says how a run ended, and for one about all of a device's schedules, which its host logs.
func programScheduleRefusalWords(notice ProgramScheduleNotice) string {
	switch err := notice.Err; {
	case err == nil || notice.Result.Outcome != "" || notice.ScheduleId == (Id{}):
		return ""
	case errors.Is(err, ErrProgramScheduleLimit):
		return "its member has as many active schedules as one may have"
	case errors.Is(err, ErrProgramVaultUnavailable):
		return "its member's vault does not open on this device"
	case errors.Is(err, ErrProgramStandingHistoryUnproved):
		return "the program's history since its approval cannot be proved"
	case errors.Is(err, ErrProgramStandingNotCovered):
		return "its approval does not cover the program as it is now"
	case errors.Is(err, ErrProgramScheduleRefused):
		return "its approval, its model or its device does not hold now; a new approval of the schedule starts it again"
	}
	return "its state could not be read; it is tried again"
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
	if err != nil || current == nil || current.Label == "" {
		return ErrProgramScheduleRefused
	}
	if string(current.Label) != model.Label {
		return fmt.Errorf("%w: %w", ErrProgramScheduleRefused, ErrProgramStandingNotCovered)
	}
	ctx = origin.modelContext(ctx, model.Model)
	if ProgramPlanModel(model.Model) {
		return self.checkProgramScheduledPlan(ctx, model)
	}
	router, err := self.InferRouter()
	if err != nil || router == nil {
		return ErrProgramScheduleRefused
	}
	return router.Check(ctx, &InferRequest{Model: model.Model})
}

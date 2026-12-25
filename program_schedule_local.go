//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon checks the approved model on the actual running host.
// A schedule cannot switch to a different machine, account or model.

package sidecar

import (
	"context"
	"errors"
	"strings"
)

// Register after the network enters the daemon. A previously detached
// network cannot replace the provider during installation.
func (self *Daemon) HostLocalProgramSchedules(networkId Id) (func(), error) {
	local, ok := self.SidecarForNetwork(networkId)
	if !ok || local == nil {
		return nil, ErrProgramScheduleRefused
	}
	host := local.localProgramScheduleHost()
	remove, err := self.HostProgramSchedules(networkId, host)
	if err != nil {
		return nil, err
	}
	if current, ok := self.SidecarForNetwork(networkId); !ok || current != local {
		remove()
		return nil, ErrProgramScheduleRefused
	}
	return remove, nil
}

// Notify the local UI without passing an opaque error, any model text or
// the signed terms. Views read the runner's committed outcomes themselves.
func (self *Sidecar) localProgramScheduleHost() *ProgramScheduleHost {
	return &ProgramScheduleHost{
		CheckModel: self.checkProgramScheduledModel,
		Report: func(notice ProgramScheduleNotice) {
			if words := programScheduleRefusalWords(notice); words != "" {
				// the list holds outcomes alone, and a refused occurrence has none, so its reason is only here
				self.log.Warningf("[programs]schedule %s starts no run: %s", notice.ScheduleId, words)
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

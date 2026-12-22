//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's own way to a run that saves what its checks found.
package sidecar

import "context"

// Runs the one due occurrence of schedule as the installed daemon does. The run saves one finding of its template's
// first check, whose entry this returns.
func ObserveProgramTemplateForTest(ctx context.Context, scheduler *ProgramScheduler, schedule Id) (*ProgramScheduleResult, Id, error) {
	scheduler.runner = &Sidecar{identity: &SidecarIdentity{SidecarId: scheduler.RunnerId}}
	scheduler.review = func(context.Context, *HarnessCall) (*programStandingDecision, error) {
		return nil, ErrProgramStandingNotCovered
	}
	var observed Id
	scheduler.Run = func(ctx context.Context, start *ProgramScheduledStart) (err error) {
		rule := templateCheckName(start.Version.Program.Template.Checks[0])
		observed, err = scheduler.observeTemplateChecks(ctx, start, []templateObservation{{Rule: rule, FindingId: NewId()}})
		return err
	}
	result, err := scheduler.RunDue(ctx, schedule)
	return result, observed, err
}

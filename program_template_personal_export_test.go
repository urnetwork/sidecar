//go:build !ios_extension && !sidecar_http

// What the external tests of a person's Run read of its unexported parts.
package sidecar

import "context"

// Claims a person's Run and goes through it, as the enclave's runner does once its person's control was proved.
func RunTemplateForPersonTest(ctx context.Context, scheduler *ProgramScheduler, program Id, control func(context.Context) error) (*ProgramScheduleResult, error) {
	schedule, result, activation, err := scheduler.claimForPerson(ctx, program, control)
	if err != nil {
		return nil, err
	}
	return scheduler.runClaimed(ctx, schedule, result, activation)
}

// Files the schedule of an approval as the person's device does once it was given, and installs it on scheduler.
func InstallForPersonTest(ctx context.Context, scheduler *ProgramScheduler, approvalId, schedule Id, canonical []byte) error {
	approval, err := ParseProgramScheduleAction(canonical, &scheduler.Standing.actions)
	if err != nil {
		return err
	}
	if err := scheduler.Standing.fileApproved(ctx, approvalId, canonical, approval); err != nil {
		return err
	}
	_, err = scheduler.installTemplate(ctx, schedule)
	return err
}

// The runner a person's device asks for a template's Run.
func TemplateRunnerForTest(ctx context.Context, standing *ProgramStanding, version *ProgramVersion, clock Clock) (Id, error) {
	return standing.templateRunner(ctx, version, clock.Now())
}

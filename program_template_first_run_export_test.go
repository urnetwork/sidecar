//go:build !ios_extension && !sidecar_http

// What the external tests of a template's first run read of its unexported parts.
package sidecar

import (
	"context"
)

// Claims and does the install one schedule's approval asks for, as the enclave's scheduler does.
func InstallTemplateForTest(ctx context.Context, scheduler *ProgramScheduler, scheduleId Id) (*ProgramScheduleResult, error) {
	return scheduler.installTemplate(ctx, scheduleId)
}

// How the install of one approved entry stands: its outcome and its branch.
func TemplateInstallForTest(ctx context.Context, standing *ProgramStanding, scheduleId, entry Id) (string, string, error) {
	end, err := standing.templateInstallState(ctx, scheduleId, entry)
	if err != nil {
		return "", "", err
	}
	return end.outcome, end.branch, nil
}

// The finished install of a release, "" for none.
func TemplateInstalledForTest(ctx context.Context, standing *ProgramStanding, program, scheduleId Id, release string) (string, error) {
	end, err := standing.templateInstallEnd(ctx, program, scheduleId, release)
	if err != nil || end == nil {
		return "", err
	}
	return end.branch, nil
}

// A failure of the way to a tool or a repository, which passes by itself.
func TemplatePassingForTest() error {
	return templatePassing(nil, "The synthetic host did not answer.")
}

// Files an approval's schedule as the member's device does once the approval is given.
func FileApprovedTemplateForTest(ctx context.Context, standing *ProgramStanding, approvalId Id, canonical []byte) error {
	approval, err := ParseProgramScheduleAction(canonical, &standing.actions)
	if err != nil {
		return err
	}
	return standing.fileApproved(ctx, approvalId, canonical, approval)
}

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

// Has open be how standing makes the person's agents repo.
func ProgramAgentsRepoForTest(standing *ProgramStanding, open func(context.Context) error) {
	standing.agentsRepo = open
}

// The tip of a member's log at which runner is an enclave of the member's agents, which reads and writes their vault, and
// no device of theirs. What it says of an earlier pin stays.
type templateEnclaveAuth struct {
	RecordAuthView
	member Id
	vault  Id
	runner Id
}

// view with runner as an enclave of member's agents.
func TemplateEnclaveAuthForTest(view RecordAuthView, member, vault, runner Id) RecordAuthView {
	return &templateEnclaveAuth{RecordAuthView: view, member: member, vault: vault, runner: runner}
}

// See RecordAuthView.
func (self *templateEnclaveAuth) Member(sidecarId Id) (Id, bool) {
	if sidecarId == self.runner {
		return Id{}, false
	}
	return self.RecordAuthView.Member(sidecarId)
}

// See RecordAuthView.
func (self *templateEnclaveAuth) Consented(repoId Id, sidecarId Id) bool {
	return sidecarId != self.runner && self.RecordAuthView.Consented(repoId, sidecarId)
}

// See RecordAuthView.
func (self *templateEnclaveAuth) Reads(repoId Id, sidecarId Id) bool {
	return repoId == self.vault && sidecarId == self.runner || self.RecordAuthView.Reads(repoId, sidecarId)
}

// See RecordAuthView.
func (self *templateEnclaveAuth) Writes(repoId Id, sidecarId Id) bool {
	return repoId == self.vault && sidecarId == self.runner || self.RecordAuthView.Writes(repoId, sidecarId)
}

// The member and vault the enclave's runs are recorded for.
func (self *templateEnclaveAuth) programRunnerVault(runner Id) (Id, Id, bool) {
	return self.member, self.vault, runner == self.runner
}

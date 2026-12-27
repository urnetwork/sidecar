//go:build !ios_extension && !sidecar_http

// What the external tests of a template's first run read of its unexported parts.
package sidecar

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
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

// Narrows the schedule of an approved action by one unit of its month, as the member's own schedule sheet does.
func NarrowScheduleForTest(ctx context.Context, standing *ProgramStanding, canonical []byte) error {
	approved, err := ParseProgramScheduleAction(canonical, &standing.actions)
	if err != nil {
		return err
	}
	narrowed, err := NewProgramStandingNarrowed(approved.Tools, &approved.Scope, approved.RunBudget.Amount, approved.MonthBudget.Amount-1, &standing.actions)
	if err != nil {
		return err
	}
	scope, err := narrowed.Body(approved, &standing.actions)
	if err != nil {
		return err
	}
	record, store, err := standing.open()
	if err != nil {
		return err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return err
	}
	head := view.history.heads[approved.Schedule.ScheduleId]
	body := proto.Clone(head.body).(*protocol.ProgramScheduleBody)
	body.Replaces, body.NarrowedScopeJson = head.entryId.Bytes(), scope
	_, err = view.appendVersion(ctx, body)
	return err
}

// Whether the install that ctx claims may still leave the enclave, as it asks before each step.
func TemplateInstallCurrentForTest(ctx context.Context) error {
	claim, _ := ctx.Value(programTemplateInstallKey{}).(*programTemplateInstallClaim)
	return claim.current(ctx)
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

// The host of an install whose person answers as a test says, one answer a try. It opens pull request 8 after them.
type TemplateInstallAnswersForTest struct {
	templateInstallPublishHost
	Answers []error
	// How often the person was asked.
	Asked int
	// Runs as the pull request opens. Nil is nothing.
	Opened func()
}

// See templatePublishHost.
func (self *TemplateInstallAnswersForTest) Deliver(ctx context.Context, args *templateDeliverArgs) (*templateDelivered, error) {
	self.Asked++
	if len(self.Answers) != 0 {
		err := self.Answers[0]
		self.Answers = self.Answers[1:]
		return nil, err
	}
	if self.Opened != nil {
		self.Opened()
	}
	return &templateDelivered{Pull: "8", Request: NewId()}, ctx.Err()
}

// See templatePublishHost.
func (self *TemplateInstallAnswersForTest) Checks(ctx context.Context, head string) (int, bool, bool, error) {
	return 1, false, true, ctx.Err()
}

// The person's no to a pull request.
func TemplateDeclinedForTest() error {
	return errTemplateDeclined
}

// Has the install that ctx claims be one on a git host, whose branch the person is asked about once it is closed.
func ParkTemplateInstallForTest(ctx context.Context, branch string, answers *TemplateInstallAnswersForTest) {
	if claim, _ := ctx.Value(programTemplateInstallKey{}).(*programTemplateInstallClaim); claim != nil {
		claim.delivered = &programTemplateHostedInstall{host: answers, settings: DefaultProgramTemplateDeliverySettings(), claim: claim, args: &templateDeliverArgs{},
			record: ProgramTemplateInstallRecord{Entry: claim.entry, Branch: branch, Parked: true}}
	}
}

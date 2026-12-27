//go:build !ios_extension && !sidecar_http

// A personal results reader can supply authenticated private evidence for
// the current installation. It never receives a record store or write handle.
package sidecar

import (
	"context"
	"maps"
	"slices"
	"time"
)

// Resolve the scope independently on the device holding the sealed result.
// An older entry, another member or another repository cannot supply a report.
type ProgramTemplateReadScope struct {
	MemberId      Id
	VaultId       Id
	ProgramId     Id
	EntryId       Id
	ScheduleId    Id
	Repository    string
	ReleaseSha256 string
	// The rule whose report is asked for, "" for the one that asks something of the person, else the newest.
	Rule string
}

// The host reads the private checks without starting a model or a new run.
type ProgramTemplateCheckReader interface {
	ReadTemplateChecks(ctx context.Context, scope ProgramTemplateReadScope) (*ProgramTemplateCheckEvidence, error)
}

// Neither marks nor approval rights can be supplied by a check reader.
type ProgramTemplateCheckEvidence struct {
	Scope   ProgramTemplateReadScope
	Checks  map[string]ProgramTemplateCheckDetail
	Fast    *ProgramTemplateCiEvidence
	Tests   map[string]time.Duration
	Open    *ProgramTemplatePullStatus
	Changes *ProgramTemplatePullStatus
}

// Results refer to one exact check revision. Existing marks come from the vault.
type ProgramTemplateCheckDetail struct {
	Revision string
	Findings []ProgramTemplateFinding
	Fixed    map[Id]bool
	NanoUsd  uint64
	Elapsed  time.Duration
	Eligible bool
}

// The reader opens the stored comparison, including its original plan.
type ProgramTemplateReportReader interface {
	ReadTemplateReport(ctx context.Context, scope ProgramTemplateReadScope) (*ProgramTemplateReportEvidence, error)
}

// The planned arms and tasks are verified separately from the grades.
type ProgramTemplateReportEvidence struct {
	Scope   ProgramTemplateReadScope
	Preview ProgramTemplateEvalPreview
	Tasks   []ProgramEvalTask
	Arms    []string
	Report  *ProgramTemplateEvalReport
	Removal *ProgramTemplatePullStatus
	Drafts  []ProgramTemplateDraftEvidence
	// The newest report of every rule, as the schedule's record names them.
	Reports []ProgramTemplateEvalRef
	// A skill's other files, which every arm with the skill had, and the harness that ran.
	Files map[string]string
	Form  SkillTranscriptForm
	// Drafts given up before they were measured.
	DroppedDrafts int
	// Of a library's first skill alone.
	Teach *ProgramTemplateTeachEvidence
}

// How far a library's first skill came, the tasks it was written from, where it would go, and its pull request.
type ProgramTemplateTeachEvidence struct {
	State  string
	Source []ProgramEvalTask
	Paths  []string
	Pull   *ProgramTemplatePullStatus
}

// The personal comparison includes the held-out grades of this draft only.
type ProgramTemplateDraftEvidence struct {
	Draft  *ProgramEvalDraft
	Grades []ProgramEvalDraftGrade
	Pull   *ProgramTemplatePullStatus
}

// Require the verified local member even when this device also hosts a runner.
func (self *ProgramStore) templateReadScope(version *ProgramVersion) (ProgramTemplateReadScope, error) {
	if self == nil || self.record == nil || self.record.writer == nil || self.scheduleReader != (Id{}) || version == nil || version.EntryId == (Id{}) || version.Program == nil ||
		!version.Program.Trusted || version.Program.Kind != ProgramKindTemplate || version.Program.Template == nil || version.Program.Template.Selection == nil {
		return ProgramTemplateReadScope{}, ErrProgramVaultUnavailable
	}
	member, err := self.readableVaultScope()
	if err != nil {
		return ProgramTemplateReadScope{}, err
	}
	program := version.Program
	template := program.Template
	if program.Id == (Id{}) || template.Selection.ScheduleId == (Id{}) || template.Selection.Repository == "" || template.Sha256 == "" {
		return ProgramTemplateReadScope{}, ErrProgramInvalid
	}
	return ProgramTemplateReadScope{MemberId: member.memberId, VaultId: member.vaultId, ProgramId: program.Id, EntryId: version.EntryId,
		ScheduleId: template.Selection.ScheduleId, Repository: template.Selection.Repository, ReleaseSha256: template.Sha256}, nil
}

// A reader does not confer authority. Recheck the writer's current signed
// state on this device, both when showing a tap and under the append lock.
func (self *ProgramStore) templatePersonalWrite(scope programVaultScope) bool {
	if self == nil || self.record == nil || self.record.writer == nil || self.scheduleReader != (Id{}) {
		return false
	}
	writer := self.record.writer
	auth, ok := writer.auth().(*configRecordAuth)
	if !ok || auth == nil || auth.acl == nil {
		return false
	}
	id := writer.sidecarId
	member, known := auth.Member(id)
	vault, exists := auth.Vault(member)
	return known && member == scope.memberId && exists && vault == scope.vaultId && !recordIsTeamLog(auth, vault) &&
		auth.Consented(vault, id) && auth.Reads(vault, id) && auth.Writes(vault, id) && auth.acl.ApprovalCapable(id) && auth.acl.ConsentedFor(id, member)
}

// A successful response belongs to the still-current vault and entry.
// On missing evidence never silently substitute an earlier report.
func (self *ProgramStore) checkTemplateRead(ctx context.Context, scope ProgramTemplateReadScope, version *ProgramVersion) error {
	after, err := self.templateReadScope(version)
	if err != nil {
		return err
	}
	after.Rule = scope.Rule
	if after != scope {
		return ErrProgramVersionConflict
	}
	return ctx.Err()
}

// The reader's check records can describe a measurement but never supply
// the committed rule window or a replacement for its signed observation.
func (self *ProgramTemplateCheckEvidence) snapshot(scope ProgramTemplateReadScope, version *ProgramVersion, edit bool) (*templateCheckSnapshot, error) {
	if self == nil || self.Scope != scope {
		return nil, ErrProgramStandingHistoryUnproved
	}
	details := make(map[string]templateRunCheck, len(self.Checks))
	for name, row := range self.Checks {
		details[name] = templateRunCheck{revision: row.Revision, findings: slices.Clone(row.Findings), fixed: maps.Clone(row.Fixed),
			nanoUsd: row.NanoUsd, elapsed: row.Elapsed, eligible: row.Eligible}
	}
	return &templateCheckSnapshot{program: scope.ProgramId, entry: scope.EntryId, health: version.health, checks: details, fast: self.Fast,
		tests: maps.Clone(self.Tests), open: self.Open, changes: self.Changes, canEdit: edit}, nil
}

// The ordinary report validator must still recompute the result and each draft.
func (self *ProgramTemplateReportEvidence) snapshot(scope ProgramTemplateReadScope) (*templateEvalSnapshot, error) {
	if self == nil || self.Scope != scope {
		return nil, ErrProgramStandingHistoryUnproved
	}
	plan := &templateEvalPlan{preview: self.Preview, tasks: slices.Clone(self.Tasks), arms: slices.Clone(self.Arms), files: maps.Clone(self.Files), form: self.Form}
	detail := &templateEvalSnapshot{program: scope.ProgramId, entry: scope.EntryId, plan: plan, report: self.Report, removal: self.Removal, dropped: self.DroppedDrafts, reports: slices.Clone(self.Reports)}
	if teach := self.Teach; teach != nil {
		detail.teach = &templateTeachResult{state: teach.State, source: slices.Clone(teach.Source), paths: slices.Clone(teach.Paths), pull: teach.Pull}
	}
	for _, draft := range self.Drafts {
		detail.drafts = append(detail.drafts, templateDraftResult{draft: draft.Draft, grades: slices.Clone(draft.Grades), pull: draft.Pull})
	}
	return detail, nil
}

//go:build !ios_extension && !sidecar_http

// One approval for the selected program version, schedule and deterministic first run (§41.7).
// A repeat finds the same selected version, schedule and enclave workspace by their durable ids.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
)

// The enclave verifies its signed tool pins independently of the repository. A workspace
// is scoped to a single schedule entry and runner, is resumable and never executes locally.
// Deliver commits only the supplied exact files at the selected base, once per entry.
// A parked proposal and an unhosted branch stay in the member's vault.
type ProgramTemplateWorkspace interface {
	// The original receipt for this entry, or nil before delivery. Deliver must
	// commit the receipt and the branch once, even after a lost response.
	Receipt(ctx context.Context) (*ProgramTemplateResult, error)
	Tool(ctx context.Context, tool, version string) (io.ReadCloser, ProgramSha256, error)
	Prepare(ctx context.Context, files map[string]string) error
	Check(ctx context.Context, check ProgramTemplateCheck, verified ProgramSha256, environment map[string]string) (output []byte, exit int, err error)
	Changes(ctx context.Context) (map[string]string, error)
	Deliver(ctx context.Context, delivery *ProgramTemplateDelivery) error
	Close() error
}

// The only permitted first-run effects. A parked delivery cannot leave the member's workspace.
type ProgramTemplateDelivery struct {
	Result ProgramTemplateResult
	Branch string
	Title  string
	// The pull request's description, in the Harness's own words.
	Body   string
	Files  map[string]string
	Parked bool
	Draft  bool
}

// The vault and run receipts. A pending approval has no schedule entry or branch.
type ProgramTemplateResult struct {
	DraftChange bool   `json:"draft_change,omitempty"`
	Program     Id     `json:"program"`
	Schedule    Id     `json:"schedule"`
	Pending     string `json:"pending,omitempty"`
	Branch      string `json:"branch,omitempty"`
	// The approved enclave has the first run and has not ended it yet. No branch stands so far.
	Running  bool `json:"running,omitempty"`
	Parked   bool `json:"parked"`
	Draft    bool `json:"draft"`
	Findings int  `json:"findings"`
	// The number of the install's own pull request on the repository's host, "" for none.
	Pull string `json:"pull,omitempty"`
	// What the enclave's record says the first run came to, "" where only this result says it (§41.29).
	Words string `json:"words,omitempty"`
}

// The install's own choices form part of the comparison, including later changes to scope.
func (self *Program) templateOrigin() string {
	copyProgram := self.clone()
	copyProgram.Template.Selection.Original = ""
	digest, err := ProgramManifestSha256(copyProgram)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", digest)
}

// A changed or imported definition without its original install evidence receives a proposal only.
func (self *Program) matchesTemplateOrigin() bool {
	selected := self.Template.Selection
	return selected != nil && selected.Original != "" && selected.Original == self.templateOrigin()
}

// Exactly the paths this review permits the runner to change.
func (self *ProgramTemplatePreview) installPaths() []string {
	var paths []string
	for _, file := range self.Files {
		if file.Action != "adopt" {
			paths = append(paths, file.Path)
		}
	}
	paths = append(paths, self.Baseline)
	for name := range self.Lockfiles {
		paths = append(paths, name)
	}
	slices.Sort(paths)
	return paths
}

// The caller must be an approval-capable person's surface. No tool registers this operation.
func (self *ProgramStanding) InstallTemplate(ctx context.Context, request *ProgramTemplateRequest, confirmed bool) (*ProgramTemplateResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if request != nil && request.DraftChange {
		return self.changeTemplateDrafts(ctx, request)
	}
	preview, program, previous, err := self.planTemplate(ctx, request, nil)
	if err != nil {
		return nil, err
	}
	if preview.PreviewSha256 != request.PreviewSha256 {
		return nil, fmt.Errorf("%w: preview changed", ErrProgramInvalid)
	}
	if !preview.CanInstall {
		return nil, ErrProgramTemplateUnavailable
	}
	record, store, err := self.open()
	if err != nil {
		return nil, err
	}
	selected := &ProgramTemplateSelection{
		Repository: preview.Repository, Base: preview.Base, Zone: preview.Zone, Schedule: preview.Trigger, Model: preview.Model,
		PreviewSha256: preview.PreviewSha256, ScheduleId: NewId(), Update: request.Update, CodeOwner: preview.CodeOwner,
	}
	selected.Files = preview.installPaths()
	if preview.Drafts != nil {
		selected.DraftModel = preview.Drafts.Model
	}
	if preview.Teach != nil {
		selected.Library = preview.Teach.Library
	}
	if preview.Practice != nil {
		selected.Practice = preview.Practice.Skill
	}
	versions, err := store.List(ctx)
	if err != nil {
		return nil, err
	}
	saved, again, err := self.templateSaved(ctx, versions, request, preview, previous)
	if err != nil {
		return nil, err
	}
	if previous != nil {
		selected.From = &previous.EntryId
	}
	program.Id = NewId()
	program.Trusted = true
	program.Template.Selection = selected
	var replaces *Id
	if again != nil {
		program.Id = again.version.Program.Id
		replaces = &again.version.EntryId
		selected.ScheduleId, selected.After = again.version.Program.Template.Selection.ScheduleId, again.after
		program.Favorite = again.version.Program.Favorite
	} else if previous != nil {
		program.Id = previous.Program.Id
		replaces = &previous.EntryId
		selected.ScheduleId = previous.Program.Template.Selection.ScheduleId
		program.Favorite = previous.Program.Favorite
	}
	for i := range program.Agents {
		program.Agents[i].Spec.Model = selected.Model
	}
	selected.Original = program.templateOrigin()
	if err := program.Validate(&self.program); err != nil {
		return nil, err
	}
	// Refuse an unsupported model before saving even the draft.
	if _, err := self.models.StandingModel(selected.Model); err != nil {
		return nil, err
	}
	if saved == nil {
		ref, err := store.Put(ctx, &ProgramPutArgs{Program: program, Replaces: replaces, Source: RecordSourceApprover, Confirmed: true, NoPending: true, save: HarnessSaveProgram})
		if err != nil {
			return nil, err
		}
		if err := record.Land(ctx, []*RecordEntryRef{ref}); err != nil {
			return nil, err
		}
	} else {
		program = saved.Program
		selected = program.Template.Selection
	}
	review, err := self.Review(ctx, &ProgramStandingRequest{ProgramId: program.Id, ScheduleId: selected.ScheduleId,
		Trigger: selected.Schedule, Zone: selected.Zone, RunnerSidecarId: preview.RunnerId, RunnerName: preview.Runner,
		Tools: program.Agents[0].Spec.Tools, RunBudgetNanoUsd: preview.RunNanoUsd, MonthBudgetNanoUsd: preview.MonthNanoUsd})
	if err != nil {
		return nil, err
	}
	if digest, err := ProgramManifestSha256(program); err != nil || digest != review.Approval.Schedule.ManifestSha256 {
		return nil, ErrProgramVersionConflict
	}
	if !preview.matchesReviewers(review.Approval) || review.Approval.Template == nil || !reflect.DeepEqual(preview.Drafts, review.Approval.Template.Drafts) ||
		review.Approval.RunBudget.Amount != preview.RunNanoUsd || review.Approval.MonthBudget.Amount != preview.MonthNanoUsd {
		return nil, ErrProgramStandingNotCovered
	}
	result := &ProgramTemplateResult{Program: program.Id, Schedule: selected.ScheduleId}
	filed, err := self.File(ctx, review)
	if err != nil {
		if pending := (*ApprovalPendingError)(nil); errors.As(err, &pending) {
			result.Pending = pending.ApprovalId.String()
			// the approval starts the first run by itself (§41.7)
			self.filings.follow()
			return result, nil
		}
		return nil, err
	}
	done, err := self.ResumeTemplate(ctx, filed.ScheduleId, filed.ScheduleEntryId)
	if errors.Is(err, errTemplateInstallRunning) {
		result.Running = true
		return result, nil
	}
	return done, err
}

// The checks run in the enclave only, with all binaries verified before any invocation.
// The host receives precisely the preview, plus baselines written from the readers below.
func (self *ProgramSettings) firstTemplateRun(ctx context.Context, workspace ProgramTemplateWorkspace, preview *ProgramTemplatePreview, result *ProgramTemplateResult, recheck func() error) error {
	verified := map[string]ProgramSha256{}
	for _, check := range preview.Checks {
		key := check.Tool + "@" + check.Version
		if _, ok := verified[key]; ok {
			continue
		}
		artifact, expected, err := workspace.Tool(ctx, check.Tool, check.Version)
		if err != nil {
			return err
		}
		if artifact == nil {
			return ErrProgramTemplateUnavailable
		}
		digest := sha256.New()
		count, err := io.Copy(digest, io.LimitReader(artifact, self.TemplateToolMaxByteCount+1))
		closeErr := artifact.Close()
		if err != nil || closeErr != nil || count == 0 || count > self.TemplateToolMaxByteCount || ProgramSha256(digest.Sum(nil)) != expected || expected != preview.ToolPins[key] || expected == (ProgramSha256{}) {
			return templateToolMismatch(check)
		}
		verified[key] = expected
	}
	planned := map[string]string{}
	for _, change := range preview.Files {
		if change.Action != "adopt" {
			planned[change.Path] = change.After
		}
	}
	if err := recheck(); err != nil {
		return err
	}
	if err := workspace.Prepare(ctx, maps.Clone(planned)); err != nil {
		return err
	}
	var baseline templateBaseline
	for _, check := range templateReadChecks(preview.Checks) {
		environment := map[string]string{"DO_NOT_TRACK": "1", "CI": "true", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off", "CARGO_NET_OFFLINE": "true", "UV_OFFLINE": "1", "NEXT_TELEMETRY_DISABLED": "1"}
		checkCtx, cancel := context.WithTimeout(ctx, time.Duration(check.Seconds)*time.Second)
		output, exit, err := workspace.Check(checkCtx, check, verified[check.Tool+"@"+check.Version], environment)
		if err == nil {
			err = checkCtx.Err()
		}
		cancel()
		if err != nil {
			return templateCommandError(err, check, preview.Runner)
		}
		if len(output) > self.TemplateOutputMaxByteCount {
			return fmt.Errorf("%w: %s output too large", ErrProgramInvalid, check.Tool)
		}
		findings, err := templateReadCheck(check.Reader, output, exit)
		if err != nil {
			return &templateBrokenCheck{tool: check.Tool}
		}
		if preview.Template == "ci-gate" && len(findings) != 0 {
			return fmt.Errorf("%w: %s gate failed", ErrProgramInvalid, check.Tool)
		}
		baseline.add(check, findings)
	}
	result.Findings = baseline.count
	actual, err := workspace.Changes(ctx)
	if err != nil {
		return err
	}
	actual = maps.Clone(actual)
	if actual == nil || len(actual) >= self.EntryMaxCount {
		return ErrProgramInvalid
	}
	for name := range actual {
		if !templatePath(name) || len(name) > self.NameMaxByteCount {
			return ErrProgramInvalid
		}
	}
	for name, before := range preview.baseLocks {
		after, changed := actual[name]
		if changed && len(after) <= self.TemplateMaxByteCount && preview.Lockfiles[name] == sha256.Sum256([]byte(before)) && templateLockAddsOnly(name, before, after) {
			planned[name] = after
		}
	}
	result.Parked = !maps.Equal(actual, planned) || preview.Hosted && preview.Previous != ""
	if _, exists := actual[preview.Baseline]; exists {
		return fmt.Errorf("%w: baseline changed outside reader", ErrProgramInvalid)
	}
	if actual[preview.Baseline], err = baseline.text(); err != nil {
		return err
	}
	title := "Install " + preview.Name + " " + preview.Version
	result.Branch = preview.branch()
	if preview.Previous != "" {
		title = "Changes checks: " + preview.Name + " " + preview.Version
	}
	result.Draft = preview.Hosted && !result.Parked
	delivery := &ProgramTemplateDelivery{Result: *result, Branch: result.Branch, Title: title, Body: preview.body(&baseline), Files: actual, Draft: result.Draft, Parked: result.Parked}
	if strings.Contains(result.Branch, "..") {
		return ErrProgramInvalid
	}
	if err := recheck(); err != nil {
		return err
	}
	return workspace.Deliver(ctx, delivery)
}

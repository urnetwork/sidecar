//go:build !ios_extension && !sidecar_http

// A private projection for one enrollment. No public request can supply a
// release pin, a checkout capability, or the fields of a signed decision.
package sidecar

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"strings"
)

// A captured offer pins both the checkout and its authenticated transport.
type programTemplateOffer struct {
	session  *programTemplateSession
	snapshot ProgramTemplateOffer
	// What the offer was read for, so a later read answers the same commit, model and runner or refuses.
	approved programTemplateApproved
}

// Reject aliases even when the host filesystem happens to distinguish
// them. The runner must compare the complete path set at first use.
func (self *ProgramTemplateOffer) valid(owner ProgramTemplateOwner, repository, task string) bool {
	if self == nil || self.Owner != owner || self.Revision == (Id{}) || self.Repository != repository || self.Task != task ||
		!templatePath(repository) || !programPlainText(task, false) || !programPlainText(self.Base, false) || self.Base == "" ||
		len(self.Files) == 0 || (self.Actions || self.Connection != (Id{})) && !self.Hosted || self.RunnerId == (Id{}) && self.Runner != "" ||
		self.Cell != (ProgramTemplateCell{}) && (self.Cell.Model != self.Model || self.Cell.Template != "" || self.Cell.Manifest != "") {
		return false
	}
	return templateGuestPaths(self.Files)
}

// Check the whole overlay before it reaches a scratch checkout. A new
// spelling cannot replace a deleted base path or turn a file into a directory.
func templateGuestPaths(trees ...map[string]string) bool {
	seen := map[string]string{}
	for _, tree := range trees {
		for name := range tree {
			key := strings.ToLower(name)
			if old, ok := seen[key]; !templatePath(name) || ok && old != name {
				return false
			}
			seen[key] = name
		}
	}
	for name := range seen {
		for {
			i := strings.LastIndexByte(name, '/')
			if i < 0 {
				break
			}
			name = name[:i]
			if _, ok := seen[name]; ok {
				return false
			}
		}
	}
	return true
}

// The source is the provisioner's signed host reader, never an inferred
// directory or a configuration from the repository under review.
func (self *programTemplateSession) offer(ctx context.Context, repository, task string) (*programTemplateOffer, error) {
	if !templatePath(repository) || task == "" || !programPlainText(task, false) {
		return nil, ErrProgramInvalid
	}
	raw, err := self.at(repository).TemplateOffer(ctx, self.owner, repository, task)
	if err != nil {
		return nil, templateRefused(err)
	}
	if !raw.valid(self.owner, repository, task) {
		return nil, ErrProgramTemplateUnavailable
	}
	offer := *raw
	offer.Files = maps.Clone(raw.Files)
	offer.ToolPins = maps.Clone(raw.ToolPins)
	if offer.Hosted && offer.RunnerId == (Id{}) && offer.CreatePriceNanoUsd == 0 {
		if offer.CreatePriceNanoUsd, err = self.createPrice(ctx); err != nil {
			return nil, templateRefused(err)
		}
	}
	if err := self.current(ctx, offer.RunnerId); err != nil {
		return nil, err
	}
	return &programTemplateOffer{session: self, snapshot: offer,
		approved: programTemplateApproved{Base: offer.Base, Model: offer.Model, RunnerId: offer.RunnerId, Runner: offer.Runner}}, nil
}

// Check the original registration before asking it to re-read anything.
func (self *programTemplateOffer) current(ctx context.Context) error {
	before := &self.snapshot
	if err := self.session.current(ctx, before.RunnerId); err != nil {
		return err
	}
	next, err := self.session.offer(self.approved.bind(ctx), before.Repository, before.Task)
	if err != nil {
		return templateRefused(err)
	}
	if !reflect.DeepEqual(next.snapshot, *before) {
		return ErrProgramTemplateUnavailable
	}
	return ctx.Err()
}

// Distinct projections own their own maps. The public preview can never
// change the registry used to check the isolated guest's artifact bytes.
func (self *programTemplateHost) TemplateRepository(ctx context.Context, repository, task string) (*ProgramTemplateRepository, error) {
	s, err := self.session(ctx)
	if err != nil {
		return nil, err
	}
	held, err := s.offer(ctx, repository, task)
	if err != nil {
		return nil, err
	}
	v := held.snapshot
	repo := &ProgramTemplateRepository{Base: v.Base, Files: maps.Clone(v.Files), Model: v.Model, Zone: v.Zone, RunnerId: v.RunnerId,
		Runner: v.Runner, CreatePriceNanoUsd: v.CreatePriceNanoUsd, Hosted: v.Hosted, Actions: v.Actions, Cell: v.Cell, Connection: v.Connection}
	repo.ReleaseTool = func(tool, version string) (ProgramSha256, bool) {
		digest, ok := v.ToolPins[tool+"@"+version]
		return digest, ok && digest != (ProgramSha256{})
	}
	if v.RunnerId == (Id{}) {
		return repo, nil
	}
	provider := s.at(repository)
	if picker, ok := provider.(programTemplateDraftProvider); ok {
		repo.DraftQuote = func(model string) (ProgramTemplateDraftQuote, error) {
			if err := held.current(ctx); err != nil {
				return ProgramTemplateDraftQuote{}, err
			}
			quote, err := picker.TemplateQuote(ctx, s.owner, v.Revision, task, model)
			if err != nil {
				return ProgramTemplateDraftQuote{}, err
			}
			if err := held.current(ctx); err != nil {
				return ProgramTemplateDraftQuote{}, err
			}
			return quote, nil
		}
	}
	if reader, ok := provider.(programTemplateTeachProvider); ok {
		repo.TeachOffer = func(library, model string) (ProgramTemplateTeachOffer, error) {
			if err := held.current(ctx); err != nil {
				return ProgramTemplateTeachOffer{}, err
			}
			found, err := reader.TemplateLibrary(ctx, s.owner, repository, v.Base, task, library, model)
			if err != nil {
				return ProgramTemplateTeachOffer{}, err
			}
			if err := held.current(ctx); err != nil {
				return ProgramTemplateTeachOffer{}, err
			}
			return found, nil
		}
	}
	if reader, ok := provider.(programTemplatePracticeProvider); ok {
		repo.PracticeOffer = func(skill, model string) (ProgramTemplatePracticeOffer, error) {
			if err := held.current(ctx); err != nil {
				return ProgramTemplatePracticeOffer{}, err
			}
			found, err := reader.TemplatePractice(ctx, s.owner, repository, v.Base, task, skill, model)
			if err != nil {
				return ProgramTemplatePracticeOffer{}, err
			}
			if err := held.current(ctx); err != nil {
				return ProgramTemplatePracticeOffer{}, err
			}
			return found, nil
		}
	}
	repo.Installed = func(ctx context.Context, program, schedule Id, release string) (*ProgramTemplateResult, error) {
		if program == (Id{}) || schedule == (Id{}) || release == "" {
			return nil, ErrProgramStandingNotCovered
		}
		if err := held.current(ctx); err != nil {
			return nil, err
		}
		result, err := provider.TemplateInstalled(ctx, s.owner, v.Revision, repository, program, schedule, release)
		if errors.Is(err, ErrProgramTemplateNotInstalled) {
			return nil, err
		}
		if err != nil || result == nil || result.Program != program || result.Schedule != schedule || result.Pending != "" {
			return nil, ErrProgramStandingNotCovered
		}
		value := *result
		if err := held.current(ctx); err != nil {
			return nil, err
		}
		return &value, nil
	}
	if v.RunnerId == s.owner.DeviceId {
		repo.OpenChecks = held.openRun
	}
	return repo, nil
}

// A detail is visible only to the authenticated member holding the same
// current version. A sponsor's tagged runner cannot inspect private reports.
func (self *programTemplateSession) readScope(ctx context.Context, scope ProgramTemplateReadScope) error {
	if err := self.current(ctx, Id{}); err != nil {
		return err
	}
	if scope.MemberId != self.owner.MemberId || scope.VaultId != self.owner.VaultId || scope.ProgramId == (Id{}) {
		return ErrProgramVaultUnavailable
	}
	_, store, err := self.host.standing.open()
	if err != nil {
		return err
	}
	version, err := store.templateSummaryVersion(ctx, scope.ProgramId)
	if err != nil {
		return err
	}
	current, err := store.templateReadScope(version)
	current.Rule = scope.Rule
	if err != nil || current != scope {
		return ErrProgramStandingHistoryUnproved
	}
	return self.current(ctx, Id{})
}

// Distinguish lack of a private details reader from an invalid signed result.
var errTemplateDetailAbsent = errors.New("template detail reader unavailable")

// If no provider can read the private detail the ordinary sealed summary
// remains available. A malformed or mismatched result is never a summary.
func (self *programTemplateHost) ReadTemplateChecks(ctx context.Context, scope ProgramTemplateReadScope) (*ProgramTemplateCheckEvidence, error) {
	s, err := self.session(ctx)
	if err == ErrProgramTemplateUnavailable {
		return nil, errTemplateDetailAbsent
	}
	if err != nil {
		return nil, err
	}
	reader, ok := s.at(scope.Repository).(ProgramTemplateCheckReader)
	if !ok {
		return nil, errTemplateDetailAbsent
	}
	if err := s.readScope(ctx, scope); err != nil {
		return nil, err
	}
	data, err := reader.ReadTemplateChecks(ctx, scope)
	if err != nil {
		return nil, err
	}
	if data == nil || data.Scope != scope {
		return nil, ErrProgramStandingHistoryUnproved
	}
	if err := s.readScope(ctx, scope); err != nil {
		return nil, err
	}
	return data, nil
}

// Comparison results are private to the exact enrolled owner and release.
func (self *programTemplateHost) ReadTemplateReport(ctx context.Context, scope ProgramTemplateReadScope) (*ProgramTemplateReportEvidence, error) {
	s, err := self.session(ctx)
	if err != nil {
		return nil, err
	}
	reader, ok := s.at(scope.Repository).(ProgramTemplateReportReader)
	if !ok {
		return nil, ErrProgramTemplateUnavailable
	}
	if err := s.readScope(ctx, scope); err != nil {
		return nil, err
	}
	data, err := reader.ReadTemplateReport(ctx, scope)
	if err != nil {
		return nil, err
	}
	if data == nil || data.Scope != scope {
		return nil, ErrProgramStandingHistoryUnproved
	}
	if err := s.readScope(ctx, scope); err != nil {
		return nil, err
	}
	return data, nil
}

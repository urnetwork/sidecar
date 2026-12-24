//go:build !ios_extension && !sidecar_http

// Import (DESIGN-COMPUTE §29.9; R-PROG-4, R-PROG-11, D-PROG-5; PROG-M13-10 as the owner's simplification of 2026-12-02
// left it, QD-1642 and QD-1645, and second-pass entry 27's item 15): the person's acts on their own device, never an
// agent's (§29.6), for the daemon's program.import.review and program.import (program_import_daemon.go), ur program
// import and the sdk's ReviewImport and Import:
//
//	review   the file the app's picker or share sheet handed over, or ur program import's, read through the device's
//	         bounded .agentx staging (Sidecar.readProgramAgentx, PROG-M13-07), which runs every reader check before it
//	         hands anything on and writes nothing to the workspace or the vault. Then the sheet (T17,
//	         program_import_sheet.go): each agent's role, model and tools, each model checked as the router will check
//	         it, a refused one marked; tools beyond the profile the program would run in dropped and listed; each budget
//	         capped by the person's own ceilings; the schedule, which arrives off; and the history the file carries,
//	         which stays in the file. The sheet's review id is random and single use, and expires after
//	         ProgramSettings.ReviewTtl. Nothing is written at review
//	import   the confirmed review id, with the person's model for each agent whose model the router refused, chosen
//	         from the sheet's models: a choice for any other agent, or of a model the sheet did not offer, is refused
//	         and leaves the review open. It writes a program of kind imported under a new id, untrusted, its Source the
//	         file's SHA-256 (second-pass entry 27's item 15), its agents and instructions as the sheet showed them, no
//	         schedule, no favorite, no parent and no history (QD-1645): a file's own trust, schedule, budget id or
//	         source never carries in. Its runs start tainted (PROG-M13-05) until the person trusts it
//	         (program_trust.go)
//
// A tagged sidecar acts for no person and refuses both (ErrProgramTaggedSidecar, §29.12). A review is held to the
// member's vault it was made in, and Import writes only there. Nothing an import brings runs before the person starts
// it. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// The compute component that holds a Sidecar's import reviews.
const programImportComponentName = "program.import"

var (
	// The review is spent, expired or was never made here: review the file again.
	ErrProgramImportReviewExpired = errors.New("import_review_expired: the import review expired or was already used")
	// The file to import is not an absolute path to a regular file.
	ErrProgramImportSource = errors.New("import_source: the import needs an absolute path to a regular .agentx file")
	// A model choice the sheet did not ask for or offer, or a refused model with no choice.
	ErrProgramImportModelChoice = errors.New("import_model_choice: pick a model the sheet offers for each agent whose model is refused, and for no other")
	// The review's holder or what it reads is not available here.
	errProgramImportUnavailable = errors.New("program import unavailable")
)

// Limits on one Sidecar's import reviews.
type programImportSettings struct {
	// Bytes of the file's text one sheet carries: names, roles, models, tools and the schedule's words. A file past it
	// is refused before a sheet is held. Zero allows no text, so no review.
	sheetMaxByteCount int
	// Reviews one Sidecar holds for their Import at once, those being read included. Zero holds none, so no import.
	reviewMaxCount int
	// Models a sheet offers for an agent whose model the router refuses. Zero offers none, so such a program cannot be
	// imported.
	modelMaxCount int
}

// A sheet is read on a terminal; a hundred agents' worth of names stays far below this.
func defaultProgramImportSettings() programImportSettings {
	return programImportSettings{sheetMaxByteCount: 256 * 1024, reviewMaxCount: 8, modelMaxCount: 64}
}

// What the import reads and writes, the Sidecar's own (newProgramImport) or a test's.
type programImportSources struct {
	// Reopen the enrolled member's own import service after archive validation.
	packs func() (*ProgramSettings, error)
	// Every reader check of PROG-M13-07, then the checked definition; nothing written.
	read func(ctx context.Context, input io.Reader) (*agentxArchive, error)
	// The Harness whose checks a run will meet; nothing is started in it.
	harness func() (*Harness, error)
	// The person's ceilings on an agent's own budget (Sidecar.programRunCeilings).
	ceilings func(ctx context.Context) (*ProgramRunCeilings, error)
	// The member's readable vault the program goes to.
	vault func() (programVaultScope, error)
	put   func(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error)
	// Whether this is a tagged sidecar, which acts for no person.
	tagged func() bool
	now    func() time.Time
}

// What Import writes, with the person's choices.
type ProgramImportChoices struct {
	// For each agent whose model the sheet marks refused, by its name, a model the sheet offers.
	Models map[string]string `json:"models,omitempty"`
}

// What Import wrote.
type ProgramImportResult struct {
	ProgramId Id          `json:"program_id"`
	Kind      ProgramKind `json:"kind"`
	Name      string      `json:"name"`
	// The file's SHA-256, lowercase hex.
	Source string `json:"source"`
	// Always false: the person trusts it on its page, after reading its instructions.
	Trusted bool `json:"trusted"`
	// The version's record entry in the member's vault, zero where the store answered none.
	EntryId Id `json:"entry_id"`
}

// One review held for its Import: the program as the sheet showed it, before its id, and the sheet.
type programImportHeld struct {
	program *Program
	sheet   *ProgramImportReview
	vault   programVaultScope
	expires time.Time
}

// A Sidecar's import reviews (see the file header).
type ProgramImport struct {
	sources  programImportSources
	settings ProgramSettings
	limits   programImportSettings

	stateLock sync.Mutex
	reviews   map[string]*programImportHeld
	// reviews being read, counted against reviewMaxCount
	reading int
}

// Registers the reviews' holder.
func init() {
	registerComputeComponent(programImportComponentName, newProgramImport, (*ProgramImport).close)
}

// The holder over host's own staging, Harness, ceilings and vault; nothing is read at construction.
func newProgramImport(host *Sidecar) (*ProgramImport, error) {
	if host == nil || host.settings == nil {
		return nil, errProgramImportUnavailable
	}
	store := func() (*ProgramStore, error) {
		return host.ProgramStore()
	}
	return newProgramImportOver(&programImportSources{
		packs: host.ProgramPacks,
		read:  host.readProgramAgentx,
		// the component's Harness as built, without AddComponent's reopening of saved runs: a review starts nothing
		harness: func() (*Harness, error) {
			component, err := sidecarComputeComponent[sidecarHarness](host, harnessComponentName)
			if err != nil {
				return nil, err
			}
			if component.harness == nil {
				return nil, errProgramImportUnavailable
			}
			return component.harness, nil
		},
		ceilings: host.programCeilingsSource(),
		vault: func() (programVaultScope, error) {
			programs, err := store()
			if err != nil {
				return programVaultScope{}, err
			}
			return programs.readableVaultScope()
		},
		put: func(ctx context.Context, args *ProgramPutArgs) (*RecordEntryRef, error) {
			programs, err := store()
			if err != nil {
				return nil, err
			}
			return programs.Put(ctx, args)
		},
		tagged: func() bool { return listenersSidecarTagged(host) },
		now:    func() time.Time { return host.settings.ClockOrReal().Now() },
	}, host.settings.Program), nil
}

// The holder over sources, as tests build it; settings nil reads the defaults.
func newProgramImportOver(sources *programImportSources, settings *ProgramSettings) *ProgramImport {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	return &ProgramImport{sources: *sources, settings: *settings, limits: defaultProgramImportSettings(),
		reviews: map[string]*programImportHeld{}}
}

// Forgets every review, so none outlives the Sidecar.
func (self *ProgramImport) close() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	clear(self.reviews)
}

// This Sidecar's import reviews.
func (self *Sidecar) ProgramImport() (*ProgramImport, error) {
	return sidecarComputeComponent[ProgramImport](self, programImportComponentName)
}

// Reviews the .agentx file at path for import: the person's act, confirmed in the app's UI or on /dev/tty. path is
// absolute, naming a regular file, a link refused. See Review.
func (self *ProgramImport) ReviewFile(ctx context.Context, path string, confirmed bool) (*ProgramImportReview, error) {
	return self.reviewFile(ctx, path, confirmed, nil)
}

// A daemon can admit an ordinary confirmed file under a harness. The
// separate pack rules still forbid that caller from resolving a reference.
func (self *ProgramImport) reviewFile(ctx context.Context, path string, confirmed bool, underHarness func() bool) (*ProgramImportReview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrProgramImportSource
	}
	// a named pipe or a device would block or never end; a link could lead anywhere the name did not say
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, ErrProgramImportSource
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, ErrProgramImportSource
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return nil, ErrProgramImportSource
	}
	return self.review(ctx, file, true, underHarness)
}

// Reviews the .agentx bytes as the person's act. An ordinary sheet is held for Import until it expires.
// A shared reference opens a fresh review for GetPack and has no import id. Every reader check runs before
// the sheet is made. A refusal names the rule and never a value from the file.
func (self *ProgramImport) Review(ctx context.Context, input io.Reader, confirmed bool) (*ProgramImportReview, error) {
	return self.review(ctx, input, confirmed, nil)
}

// A reference is priced for the recipient and leaves no program review
// behind. Ordinary imports keep their single-use model-choice sheet.
func (self *ProgramImport) review(ctx context.Context, input io.Reader, confirmed bool, underHarness func() bool) (*ProgramImportReview, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if input == nil {
		return nil, ErrProgramImportSource
	}
	if self.sources.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	vault, err := self.sources.vault()
	if err != nil {
		return nil, err
	}
	if err := self.claimReading(); err != nil {
		return nil, err
	}
	defer self.releaseReading()
	archive, err := self.sources.read(ctx, input)
	if err != nil {
		return nil, err
	}
	if archive != nil && archive.reference != nil {
		return self.reviewReference(ctx, vault, archive, underHarness)
	}
	if archive == nil || archive.definition == nil {
		return nil, errProgramImportUnavailable
	}
	program, sheet, err := self.sheet(ctx, archive)
	if err != nil {
		return nil, err
	}
	if current, err := self.sources.vault(); err != nil || current != vault {
		return nil, ErrProgramVaultUnavailable
	}
	reviewId := rand.Text()
	testHookSecret("program.import.review", []byte(reviewId))
	sheet.ReviewId = reviewId
	sheet.Expires = self.sources.now().Add(self.settings.ReviewTtl)
	held := &programImportHeld{program: program, sheet: sheet, vault: vault, expires: sheet.Expires}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	testHookBarrier("program.import.held.before", "")
	self.reviews[reviewId] = held
	testHookBarrier("program.import.held.after", "")
	return sheet.clone(), nil
}

// Counts a review being read against the bound, after forgetting the expired.
func (self *ProgramImport) claimReading() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	now := self.sources.now()
	for id, held := range self.reviews {
		if !now.Before(held.expires) {
			delete(self.reviews, id)
		}
	}
	if self.limits.reviewMaxCount <= len(self.reviews)+self.reading {
		return fmt.Errorf("%w: %d import reviews are open; import or let one expire first", errProgramImportUnavailable,
			len(self.reviews)+self.reading)
	}
	self.reading += 1
	return nil
}

// Ends claimReading's count.
func (self *ProgramImport) releaseReading() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.reading -= 1
}

// Takes reviewId's review out once choices fit it: a refused model with no choice, a choice for another agent or of
// a model the sheet does not offer leaves the review open for the person to choose again.
func (self *ProgramImport) take(reviewId string, choices *ProgramImportChoices) (*programImportHeld, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	held := self.reviews[reviewId]
	if held == nil {
		return nil, ErrProgramImportReviewExpired
	}
	if !self.sources.now().Before(held.expires) {
		delete(self.reviews, reviewId)
		return nil, ErrProgramImportReviewExpired
	}
	if err := held.sheet.fits(choices); err != nil {
		return nil, err
	}
	testHookBarrier("program.import.take.before", "")
	delete(self.reviews, reviewId)
	testHookBarrier("program.import.take.after", "")
	return held, nil
}

// Writes reviewId's program with the person's choices: the person's act, as for Review (see the file header). The
// review is spent once its choices fit, whatever the write's outcome.
func (self *ProgramImport) Import(ctx context.Context, reviewId string, choices *ProgramImportChoices, confirmed bool) (*ProgramImportResult, error) {
	if !confirmed {
		return nil, ErrProgramConfirmationRequired
	}
	if self.sources.tagged() {
		return nil, ErrProgramTaggedSidecar
	}
	if choices == nil {
		choices = &ProgramImportChoices{}
	}
	held, err := self.take(reviewId, choices)
	if err != nil {
		return nil, err
	}
	if vault, err := self.sources.vault(); err != nil || vault != held.vault {
		return nil, ErrProgramVaultUnavailable
	}
	program := held.program.clone()
	// A foreign archive cannot opt this person into sending a transcript to
	// another provider, switching models or running an extra shell command.
	for index := range program.Agents {
		spec := &program.Agents[index].Spec
		spec.Mentor, spec.Fallback, spec.Test = "", "", ""
		spec.MentorLabelAcknowledged = false
	}
	if 0 < len(choices.Models) {
		harness, err := self.sources.harness()
		if err != nil {
			return nil, err
		}
		for i := range program.Agents {
			model, chosen := choices.Models[program.Agents[i].Spec.Name]
			if !chosen {
				continue
			}
			// the router may have changed its mind since the sheet: the choice is checked again as a run will check it
			if err := harness.router.Check(ctx, &InferRequest{Model: model}); err != nil {
				return nil, fmt.Errorf("%w: the router refuses the model chosen for agent %s now", ErrProgramImportModelChoice,
					program.Agents[i].Spec.Name)
			}
			program.Agents[i].Spec.Model = model
		}
	}
	program.Id = NewId()
	if program.Template == nil {
		program.Kind = ProgramKindImported
	}
	program.Trusted = false
	program.Favorite = false
	program.Parent = nil
	program.Source = held.sheet.Sha256
	if err := program.Validate(&self.settings); err != nil {
		return nil, err
	}
	selected := map[string]string{}
	for agent, model := range choices.Models {
		if ProgramPlanModel(model) {
			selected[agent] = model
		}
	}
	if err := programPlanSelections(program, nil, RecordSourceApprover, selected); err != nil {
		return nil, err
	}
	ref, err := self.sources.put(ctx, &ProgramPutArgs{Program: program, Source: RecordSourceApprover, Confirmed: true, PlanModels: selected, save: HarnessSaveProgram})
	if err != nil {
		return nil, err
	}
	result := &ProgramImportResult{ProgramId: program.Id, Kind: program.Kind, Name: program.Name, Source: program.Source}
	if ref != nil {
		result.EntryId = ref.EntryId
	}
	return result, nil
}

// A deep copy, so a held review's program never aliases what Import edits. DeclaredWork, the file's declared plan,
// is shared: nothing here edits it.
func (self *Program) clone() *Program {
	copied := *self
	copied.Template = self.Template.clone()
	copied.Import = self.Import.clone()
	if self.Parent != nil {
		parent := *self.Parent
		copied.Parent = &parent
	}
	copied.Agents = make([]ProgramAgent, len(self.Agents))
	for i, agent := range self.Agents {
		copied.Agents[i] = agent
		copied.Agents[i].Spec.Tools = slices.Clone(agent.Spec.Tools)
		copied.Agents[i].Spec.Reviewer = agent.Spec.Reviewer.clone()
		copied.Agents[i].Spec.ReviewerDisclosure = agent.Spec.ReviewerDisclosure.clone()
		if agent.Spec.Budget != nil {
			budget := *agent.Spec.Budget
			copied.Agents[i].Spec.Budget = &budget
		}
		if agent.Spec.Program != nil {
			program := *agent.Spec.Program
			copied.Agents[i].Spec.Program = &program
		}
		if agent.Spec.Parent != nil {
			parent := *agent.Spec.Parent
			copied.Agents[i].Spec.Parent = &parent
		}
	}
	copied.Edges = slices.Clone(self.Edges)
	copied.Inputs = slices.Clone(self.Inputs)
	return &copied
}

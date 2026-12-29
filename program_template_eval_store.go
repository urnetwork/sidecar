//go:build !ios_extension && !sidecar_http

// The reports of the eval suite (DESIGN-COMPUTE §41.19). A report is whole, with its plan, its tasks and each run's
// grade, in one file of the program's own branch in the member's repository, ur/evals/reports. The schedule's signed
// record names each rule's newest one by its commit, its file and its SHA-256, so the branch alone proves nothing and a
// changed file is refused. Reading one computes the verdict again from the grades. A repository on a git host gets no
// such branch: its reports stay sealed on the runner, and the record's words are what the person's other devices show.
package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"path"
	"slices"
	"strings"
	"time"
)

const (
	// The branch the reports are on, and their folder there.
	templateEvalBranch = "ur/evals/reports"
	templateEvalFolder = ".ur/evals/reports/"
	// The layout of a report's file.
	templateEvalStoredFormat = 1
)

// One rule's whole measurement, as its file holds it.
type templateEvalStored struct {
	Format  int                        `json:"format"`
	Rule    string                     `json:"rule"`
	Preview ProgramTemplateEvalPreview `json:"preview"`
	Tasks   []ProgramEvalTask          `json:"tasks"`
	Arms    []string                   `json:"arms"`
	Report  *ProgramTemplateEvalReport `json:"report"`
	Drafts  *templateEvalStoredDrafts  `json:"drafts,omitempty"`
	// Of a skill alone: the other files of its folder, and the harness whose records say what was opened.
	Files map[string]string   `json:"files,omitempty"`
	Form  SkillTranscriptForm `json:"form,omitempty"`
	// Of a library's first skill alone.
	Teach *templateEvalStoredTeach `json:"teach,omitempty"`
}

// How far a library's first skill came, the tasks it was written from, and where it would go.
type templateEvalStoredTeach struct {
	State  string            `json:"state"`
	Source []ProgramEvalTask `json:"source"`
	Paths  []string          `json:"paths"`
}

// The report in the words a person reads.
func (self *templateEvalStored) words() string {
	if self.Teach != nil {
		return self.Report.teachWords(self.Teach.State)
	}
	return self.Report.skillWords()
}

// How far its skill came, "" for a rule's report.
func (self *templateEvalStored) teachState() string {
	if self.Teach == nil {
		return ""
	}
	return self.Teach.State
}

// The drafts of one rule, with the plan they share.
type templateEvalStoredDrafts struct {
	Plan   templateEvalStoredDraftPlan `json:"plan"`
	Drafts []templateEvalStoredDraft   `json:"drafts"`
}

// What of a draft plan its comparison is computed from.
type templateEvalStoredDraftPlan struct {
	Model        string            `json:"model"`
	Source       []ProgramEvalTask `json:"source"`
	Held         []ProgramEvalTask `json:"held"`
	Runs         int               `json:"runs"`
	Margin       float64           `json:"margin"`
	Deviation    float64           `json:"deviation"`
	Minimum      float64           `json:"minimum"`
	Points       int               `json:"points"`
	Conservative bool              `json:"conservative"`
}

// One draft with its grades on the held-out tasks.
type templateEvalStoredDraft struct {
	Scope  string                  `json:"scope"`
	Text   string                  `json:"text"`
	Grades []ProgramEvalDraftGrade `json:"grades"`
}

// The plan's facts for its file.
func (self *ProgramEvalDraftPlan) stored() templateEvalStoredDraftPlan {
	return templateEvalStoredDraftPlan{Model: self.model, Source: self.source, Held: self.held, Runs: self.settings.EvalRunCount, Margin: self.settings.EvalMargin,
		Deviation: self.power.deviation, Minimum: self.power.minimum, Points: self.power.points, Conservative: self.power.conservative}
}

// The plan a file was written from, used as it was then. The settings today only bound its texts.
func (self *templateEvalStoredDraftPlan) plan(rule ProgramEvalRule, settings *ProgramSettings) *ProgramEvalDraftPlan {
	plan := &ProgramEvalDraftPlan{model: self.Model, rule: rule, settings: *settings, source: self.Source, held: self.Held,
		power: templateEvalPower{deviation: self.Deviation, minimum: self.Minimum, points: self.Points, conservative: self.Conservative}}
	plan.settings.EvalRunCount, plan.settings.EvalMargin = self.Runs, self.Margin
	plan.used.Store(true)
	return plan
}

// The report's evidence for the view that computes it again. A file that isn't exactly the one the record names is
// refused.
func (self *ProgramTemplateEvalRef) evidence(raw []byte, scope ProgramTemplateReadScope, settings *ProgramSettings) (*ProgramTemplateReportEvidence, error) {
	stored := &templateEvalStored{}
	if len(raw) == 0 || settings.templateEval().ReportMaxByteCount < len(raw) || ProgramSha256(sha256.Sum256(raw)) != self.Sha256 || json.Unmarshal(raw, stored) != nil ||
		stored.Format != templateEvalStoredFormat || stored.Rule != self.Rule || stored.Report == nil || stored.Preview.RuleSha256 != self.RuleSha256 ||
		stored.Preview.Model != self.Model || stored.Preview.CliVersion != self.CliVersion || stored.Report.Verdict != self.Verdict ||
		stored.Preview.Library != self.Library || stored.Preview.LibrarySha256 != self.LibrarySha256 || stored.teachState() != self.Teach || stored.Preview.FolderSha256 != self.FolderSha256 || self.Teach == "" && len(stored.Arms) < 2 {
		return nil, ErrProgramStandingHistoryUnproved
	}
	evidence := &ProgramTemplateReportEvidence{Scope: scope, Preview: stored.Preview, Tasks: stored.Tasks, Arms: stored.Arms, Report: stored.Report, Files: stored.Files, Form: stored.Form}
	if teach := stored.Teach; teach != nil {
		evidence.Teach = &ProgramTemplateTeachEvidence{State: teach.State, Source: teach.Source, Paths: teach.Paths}
	}
	if stored.Drafts != nil {
		plan := stored.Drafts.Plan.plan(stored.Preview.rule(stored.Arms[1]), settings)
		for _, draft := range stored.Drafts.Drafts {
			evidence.Drafts = append(evidence.Drafts, ProgramTemplateDraftEvidence{Draft: &ProgramEvalDraft{plan: plan, scope: draft.Scope, text: draft.Text}, Grades: draft.Grades})
		}
	}
	return evidence, nil
}

// Whether a record's report is one a runner writes.
func (self *ProgramTemplateEvalRef) valid() bool {
	commit, err := hex.DecodeString(cmp.Or(self.Commit, strings.Repeat("0", 40)))
	verdicts := []string{"helps", "hurts", "costs more for nothing", "no detectable difference"}
	if path.Base(self.Rule) == skillFileName {
		verdicts = append(verdicts, templateVerdictRare)
	}
	if self.Library != "" {
		if !templateLibraryFits(self.Library) || self.LibrarySha256 == (ProgramSha256{}) {
			return false
		}
		if self.Teach != templateTeachMeasured {
			// nothing was measured, so there is no text and nothing is claimed of one
			if self.Teach != templateTeachNotNeeded && self.Teach != templateTeachDropped || self.RuleSha256 != (ProgramSha256{}) {
				return false
			}
			verdicts = []string{""}
		}
	} else if self.Teach != "" || self.LibrarySha256 != (ProgramSha256{}) {
		return false
	}
	return self.Rule != "" && programPlainText(self.Rule, false) && self.Words != "" && programPlainText(self.Words, false) && programPlainText(self.Model, false) &&
		programPlainText(self.CliVersion, false) && (self.RuleSha256 != (ProgramSha256{}) || verdicts[0] == "") && self.Settings != (ProgramSha256{}) && self.Sha256 != (ProgramSha256{}) &&
		3 <= self.Runs && 0 <= self.SpreadPpm && self.SpreadPpm <= 1e6 && 0 < self.AtMillis && err == nil && len(commit) == 20 &&
		strings.HasPrefix(self.File, templateEvalFolder) && templatePath(self.File) &&
		slices.Contains(verdicts, self.Verdict)
}

// Commits a rule's report to the reports' branch, in the member's repository alone, and answers what the record holds.
func (self *templateEvaluation) keep(ctx context.Context, rule *templateEvalRule, stored *templateEvalStored, at time.Time) (*ProgramTemplateEvalRef, error) {
	raw, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	if self.settings.templateEval().ReportMaxByteCount < len(raw) {
		return nil, templateRefusal(nil, "The report of %s is larger than a report may be, so it wasn't kept.", rule.name())
	}
	ref := &ProgramTemplateEvalRef{Rule: rule.name(), RuleSha256: stored.Preview.RuleSha256, Model: stored.Preview.Model, CliVersion: stored.Preview.CliVersion, Settings: self.cell.Settings,
		Runs: stored.Preview.Runs, SpreadPpm: stored.Report.spreadPpm(), AtMillis: at.UnixMilli(), Verdict: stored.Report.Verdict, Words: stored.words(),
		Library: stored.Preview.Library, LibrarySha256: stored.Preview.LibrarySha256, Teach: stored.teachState(), FolderSha256: stored.Preview.FolderSha256,
		File: templateEvalFolder + rule.file(), Sha256: sha256.Sum256(raw)}
	if ref.Commit, err = self.rooms.EvalKeep(ctx, map[string]string{ref.File: string(raw)}, "Report on "+templateDeliveryLine(rule.name(), 200)+"\n\n"+ref.Words); err != nil {
		return nil, err
	}
	if !ref.valid() {
		return nil, ErrProgramInvalid
	}
	return ref, nil
}

// The newest reports among a schedule's versions, nil for none. A run that ended before it could look has none of its
// own, so an earlier run's stand.
func (self *programScheduleHistory) templateReports(head *programScheduleVersion, settings *ProgramSettings) []ProgramTemplateEvalRef {
	for version := head; version != nil; version = self.entries[recordIdOf(version.body.GetReplaces())] {
		if result := programTemplateRunResult(version.body.GetLastResultJson(), settings); result != nil && len(result.Reports) != 0 {
			return slices.Clone(result.Reports)
		}
	}
	return nil
}

// The schedule's record of one installed eval suite, as this device's copy of the vault has it: its newest reports and
// its proposals' pull request.
func (self *ProgramStanding) templateEvalRecord(ctx context.Context, program, schedule Id) ([]ProgramTemplateEvalRef, *ProgramTemplateRunDelivery, error) {
	record, store, err := self.open()
	if err != nil {
		return nil, nil, err
	}
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		return nil, nil, err
	}
	head := view.history.heads[schedule]
	if head == nil || recordIdOf(head.body.GetProgramId()) != program {
		return nil, nil, ErrProgramStandingHistoryUnproved
	}
	proposed, _ := view.history.templateProposed(head, &self.program)
	return view.history.templateReports(head, &self.program), proposed, nil
}

// Which of the reports a reader asked for: a rule's, or with no rule the newest that asks something of the person, by its
// verdict or by a change in the open pull request, then the newest.
func templateEvalAsked(reports []ProgramTemplateEvalRef, rule string, proposed *ProgramTemplateRunDelivery) *ProgramTemplateEvalRef {
	var found *ProgramTemplateEvalRef
	asks := func(ref *ProgramTemplateEvalRef) bool {
		return proposed.status() != nil && slices.ContainsFunc(proposed.Findings, func(finding ProgramTemplateDeliveredFinding) bool {
			return finding.Place == templateEvalPlace(ref.Rule, ref.RuleSha256)
		})
	}
	weight := func(ref *ProgramTemplateEvalRef) int64 {
		if ref.Verdict == "hurts" || ref.Verdict == "costs more for nothing" || asks(ref) {
			return math.MaxInt64/2 + ref.AtMillis
		}
		return ref.AtMillis
	}
	for i := range reports {
		ref := &reports[i]
		if rule == ref.Rule || rule == "" && (found == nil || weight(found) < weight(ref)) {
			found = ref
		}
	}
	return found
}

var _ ProgramTemplateReportReader = (*programTemplateNative)(nil)

// See ProgramTemplateReportReader. Only this member's own record and repository are read.
func (self *programTemplateNative) ReadTemplateReport(ctx context.Context, scope ProgramTemplateReadScope) (*ProgramTemplateReportEvidence, error) {
	records, ok := self.installs.(interface {
		templateEvalRecord(ctx context.Context, program, schedule Id) ([]ProgramTemplateEvalRef, *ProgramTemplateRunDelivery, error)
	})
	if !ok || !self.available() {
		return nil, ErrProgramTemplateUnavailable
	}
	place, err := self.place(ctx, scope.Repository)
	if err != nil {
		return nil, err
	}
	reports, proposed, err := records.templateEvalRecord(ctx, scope.ProgramId, scope.ScheduleId)
	if err != nil {
		return nil, err
	}
	ref := templateEvalAsked(reports, scope.Rule, proposed)
	if ref == nil {
		return nil, templateRefusal(ErrProgramTemplateUnavailable, "The eval suite has no report of this rule yet.")
	}
	raw, err := self.repositories.report(ctx, place, ref)
	if err != nil {
		return nil, err
	}
	evidence, err := ref.evidence([]byte(raw), scope, self.settings)
	if err != nil {
		return nil, err
	}
	evidence.Reports = reports
	if pull := proposed.status(); pull != nil {
		for _, finding := range proposed.Findings {
			switch {
			case finding.Place != templateEvalPlace(ref.Rule, ref.RuleSha256):
			case finding.Change == ProgramTemplateChangeRemove:
				evidence.Removal = pull
			case finding.Change == ProgramTemplateChangeAdd && evidence.Teach != nil:
				evidence.Teach.Pull = pull
			case finding.Change == ProgramTemplateChangeDraft:
				for i := range evidence.Drafts {
					if evidence.Drafts[i].Draft.scope == finding.Rule {
						evidence.Drafts[i].Pull = pull
					}
				}
			}
		}
	}
	return evidence, nil
}

// The sealed store's name for a report on a hosted repository's rule, which says nothing of either.
func (self programTemplatePlaceKey) reportName(file string) string {
	digest := sha256.Sum256([]byte("ur template report\x00" + self.connection.String() + "\x00" + self.name + "\x00" + file))
	return hex.EncodeToString(digest[:])
}

// Keeps a hosted repository's newest report on one rule on this runner, sealed, over the one before.
func (self *programTemplateRepositories) keepReport(ctx context.Context, place programTemplatePlace, file, text string) error {
	repository, release, err := self.open(ctx, place)
	if err != nil {
		return err
	}
	defer release()
	if place.host == nil || repository.kept == nil {
		return ErrProgramTemplateUnavailable
	}
	writer, err := repository.kept.Create(place.key().reportName(file))
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := io.WriteString(writer, text); err != nil {
		return err
	}
	return writer.Commit()
}

// The report a record names: from its commit on the reports' branch, or as its runner keeps it for a repository on a git
// host. Its reader holds the bytes to the record's digest.
func (self *programTemplateRepositories) report(ctx context.Context, place programTemplatePlace, ref *ProgramTemplateEvalRef) (string, error) {
	if place.host == nil {
		return self.branchText(ctx, place, templateEvalBranch, ref.Commit, ref.File)
	}
	repository, release, err := self.open(ctx, place)
	if err != nil {
		return "", err
	}
	defer release()
	elsewhere := templateRefusal(ErrProgramTemplateUnavailable, "The whole report is kept in the agents' enclave that measured it. In words: %s: %s", ref.Rule, ref.Words)
	if repository.kept == nil {
		return "", elsewhere
	}
	reader, err := repository.kept.Open(place.key().reportName(ref.File))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return "", elsewhere
	}
	if err != nil {
		return "", err
	}
	defer reader.Close()
	raw, err := io.ReadAll(io.LimitReader(reader, int64(self.settings.templateEval().ReportMaxByteCount)+1))
	if err != nil {
		return "", err
	}
	if ProgramSha256(sha256.Sum256(raw)) != ref.Sha256 {
		// the newest one alone is kept, from before its run's end is in the record
		return "", templateRefusal(ErrProgramTemplateUnavailable, "The agents' enclave has measured this rule again since, and that run's end isn't recorded yet. In words: %s: %s", ref.Rule, ref.Words)
	}
	return string(raw), nil
}

// One file of a commit that a template's own branch on evs holds.
func (self *programTemplateRepositories) branchText(ctx context.Context, place programTemplatePlace, branch, at, file string) (string, error) {
	commit, err := evsGitOidDecodeHex([]byte(at))
	if err != nil || !templateOwnBranch(branch) {
		return "", ErrProgramInvalid
	}
	tree, err := func() (*programTemplateTree, error) {
		repository, release, err := self.open(ctx, place)
		if err != nil {
			return nil, err
		}
		defer release()
		tip, err := repository.fetch(ctx, branch)
		if err != nil {
			return nil, err
		}
		if tip == nil {
			return nil, templateRefusal(nil, "The branch %s is gone from the repository.", branch)
		}
		held, err := repository.holds(ctx, *tip, commit)
		if err != nil {
			return nil, err
		}
		if !held {
			return nil, templateRefusal(nil, "The branch %s no longer holds this report.", branch)
		}
		return repository.read(ctx, commit)
	}()
	if err != nil {
		return "", err
	}
	texts, err := self.texts(ctx, place, tree, []string{file})
	if errors.Is(err, ErrProgramInvalid) {
		return "", ErrProgramStandingHistoryUnproved
	}
	return texts[file], err
}

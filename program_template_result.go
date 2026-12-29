//go:build !ios_extension && !sidecar_http

// What a template's run came to, kept with the run's own end (DESIGN-COMPUTE §41.8, "The run's record"): the words the
// person reads, each refusal and failed attempt, each check's state and the mutation score. The runner that claimed the
// run writes it once, with the terminal version of the schedule, and nothing in it is an instruction or an authority.
package sidecar

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/urnetwork/sidecar/protocol"
)

// How a template's run ended, beside the schedule's own outcome.
const (
	// The checks found nothing to fix.
	ProgramTemplateRunQuiet = "quiet"
	// Every check passed on the finished work.
	ProgramTemplateRunPassed = "passed"
	// No attempt passed the checks.
	ProgramTemplateRunFailed = "failed"
	// The guard refused two changes (§41.11).
	ProgramTemplateRunRefused = "refused"
	// A check, a tool or the enclave can't run or be read (§41.8).
	ProgramTemplateRunBroken = "broken"
	// The run lost its approval, its budget, its time or its runner.
	ProgramTemplateRunStopped = "stopped"
	// The program's own open pull request has all this run could give it, or waits for its person (§41.12).
	ProgramTemplateRunHeld = "held"
)

// What a run says beside its verdict.
const (
	// A finding the agent left, with its reason, for the person's yes or no.
	ProgramTemplateNoteQuestion = "question"
	// A crash whose minimized input didn't reproduce three times of three.
	ProgramTemplateNoteFlaky = "flaky"
	// A fuzz target that found nothing, with the time it had.
	ProgramTemplateNoteQuiet = "quiet"
	// Unused code no signal from outside the code confirms.
	ProgramTemplateNoteOwner = "owner"
	// A change the checks themselves need, for a pull request of its own.
	ProgramTemplateNoteChanges = "changes"
	// A rule, a task or a draft the eval suite was asked for and didn't measure, or findings no fix of which can be
	// proved where the run was.
	ProgramTemplateNoteUnmeasured = "unmeasured"
)

// One check's line in the result, by the linter's name where one tool runs several.
type ProgramTemplateRunCheck struct {
	Name string `json:"name"`
	// "passed", "findings" or "paused".
	State string `json:"state"`
	Fixed int    `json:"fixed"`
	Left  int    `json:"left"`
}

// One thing the run asks or tells. Text is the Harness's own; Reason is the agent's, which nothing acts on.
type ProgramTemplateRunNote struct {
	Kind   string `json:"kind"`
	Rule   string `json:"rule,omitempty"`
	Place  string `json:"place,omitempty"`
	Text   string `json:"text"`
	Reason string `json:"reason,omitempty"`
	// The SHA-256, in hex, of the line Place names, without its indent: what a question's yes covers.
	Line string `json:"line,omitempty"`
}

// See the file header. A program's page, its checks and the schedule's record show the same one.
type ProgramTemplateRunResult struct {
	Words    string                    `json:"words"`
	State    string                    `json:"state"`
	Fixed    int                       `json:"fixed"`
	Left     int                       `json:"left"`
	Attempts int                       `json:"attempts"`
	Checks   []ProgramTemplateRunCheck `json:"checks,omitempty"`
	Refusals []string                  `json:"refusals,omitempty"`
	Failures []string                  `json:"failures,omitempty"`
	Notes    []ProgramTemplateRunNote  `json:"notes,omitempty"`
	// Every finding the run's last reports still have, whatever is said of it, each by its key (templateStandingKey). nil
	// where it isn't known: a run that came to no end of its own, or one that left more than a record names.
	Standing []string                      `json:"standing,omitzero"`
	Score    *ProgramTemplateMutationScore `json:"score,omitempty"`
	Millis   int64                         `json:"millis"`
	NanoUsd  uint64                        `json:"nano_usd"`
	// Where the program's branch and pull request stand, nil for none (§41.12).
	Delivery *ProgramTemplateRunDelivery `json:"delivery,omitempty"`
	// The program's earlier pull request, which this run found merged or closed, nil for none.
	Ended *ProgramTemplateEndedPull `json:"ended,omitempty"`
	// The same two for its "Changes checks:" pull request, which no fix depends on (§41.11).
	Changes      *ProgramTemplateRunDelivery `json:"changes,omitempty"`
	ChangesEnded *ProgramTemplateEndedPull   `json:"changes_ended,omitempty"`
	// The eval suite's newest report on each rule, this run's and the earlier ones' that still stand (§41.19).
	Reports []ProgramTemplateEvalRef `json:"reports,omitempty"`
	// The last drafting of a skill's practice tasks, this run's or an earlier one's, nil for none (§60.5).
	Practice *ProgramTemplatePracticeRun `json:"practice,omitempty"`
	// What a first run or an update installed in a repository on a git host, nil for any other run (§41.29).
	Install *ProgramTemplateInstallRecord `json:"install,omitempty"`
}

// An install in a repository on a git host, as its runner's signed record has it: a commit there names no record of the
// member's.
type ProgramTemplateInstallRecord struct {
	// The schedule entry whose approval asked for it.
	Entry    Id     `json:"entry"`
	Branch   string `json:"branch"`
	Findings int    `json:"findings"`
	// It waited for the person's own answer, since it changes files the preview didn't list or an installed one's checks.
	Parked bool `json:"parked,omitempty"`
	// Its pull request on the host and whether it was marked ready, "" while the person has not answered.
	Pull  string `json:"pull,omitempty"`
	Ready bool   `json:"ready,omitempty"`
}

// Whether the record is one a runner writes.
func (self *ProgramTemplateInstallRecord) valid() bool {
	if self == nil {
		return true
	}
	number, err := strconv.Atoi(cmp.Or(self.Pull, "1"))
	return self.Entry != (Id{}) && self.Findings >= 0 && templateOwnBranch(self.Branch) && err == nil && 0 < number &&
		(self.Pull == "" || strconv.Itoa(number) == self.Pull) && (self.Pull != "" || !self.Ready && self.Parked)
}

// A problem of the run's tools or repository, in words the person reads. The run changes nothing to get past it.
type templateRunProblem struct {
	text string
	err  error
}

// The words, as the run reports them.
func (self *templateRunProblem) Error() string {
	return self.text
}

// The refusal under them.
func (self *templateRunProblem) Unwrap() error {
	return self.err
}

// The words of an error that says the run's task or environment is broken, "" for any other.
func templateProblemWords(err error) string {
	var broken *templateBrokenCheck
	var missing *templateMissingCommand
	var problem *templateRunProblem
	switch {
	case errors.As(err, &missing):
		return missing.Error()
	case errors.As(err, &broken):
		return broken.Error()
	case errors.As(err, &problem):
		return problem.Error()
	}
	return ""
}

// text on one line of at most limit characters.
func templateResultText(text string, limit int) string {
	text = HarnessSanitizeLine(strings.Join(strings.Fields(strings.ToValidUTF8(text, "\uFFFD")), " "))
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	if limit <= 0 {
		return ""
	}
	cut, count := 0, 0
	for index := range text {
		if count == limit-1 {
			cut = index
			break
		}
		count++
	}
	return text[:cut] + "…"
}

// Each check's line: what the base had, what the finished work left, and the checks the person's marks paused.
func templateRunChecks(checks []ProgramTemplateCheck, base, candidate []*templateMachineReport, paused map[string]bool) []ProgramTemplateRunCheck {
	rows := []ProgramTemplateRunCheck{}
	at := map[string]int{}
	row := func(name string) *ProgramTemplateRunCheck {
		index, ok := at[name]
		if !ok {
			index = len(rows)
			at[name] = index
			rows = append(rows, ProgramTemplateRunCheck{Name: name})
		}
		return &rows[index]
	}
	count := func(reports []*templateMachineReport, add func(name string)) {
		for i, report := range reports {
			if i >= len(checks) || report == nil {
				continue
			}
			active, _ := report.withoutPaused(checks[i], paused)
			for _, finding := range active.findings {
				add(templateFindingName(checks[i], finding))
			}
		}
	}
	for i := range checks {
		if i < len(base) && base[i] != nil {
			row(checks[i].Tool)
		}
	}
	before := map[string]int{}
	count(base, func(name string) {
		before[name]++
		row(name).Left++
	})
	if candidate != nil {
		for i := range rows {
			rows[i].Left = 0
		}
		count(candidate, func(name string) { row(name).Left++ })
	}
	for i := range rows {
		rows[i].State = "passed"
		if rows[i].Left != 0 {
			rows[i].State = "findings"
		}
		if candidate != nil {
			rows[i].Fixed = max(0, before[rows[i].Name]-rows[i].Left)
		}
	}
	for _, check := range checks {
		names := map[string]bool{}
		for rule := range paused {
			if rule == templateCheckName(check) {
				names[check.Tool] = true
			} else if linter := templateCheckLinter(check, rule); linter != "" {
				names[linter] = true
			}
		}
		for name := range names {
			row(name).State = "paused"
		}
	}
	return rows
}

// The name a finding is counted under: its linter's where one tool runs several, else its tool's.
func templateFindingName(check ProgramTemplateCheck, finding string) string {
	return cmp.Or(templateCheckLinter(check, templateFindingCheck(check, finding)), check.Tool)
}

// What the run came to, from the Harness's own counts and refusals. The agent's words never enter it, but as a note's
// reason. name is the program's.
func templateRunOutcome(name string, run *templateRunResult, err error) *ProgramTemplateRunResult {
	result := &ProgramTemplateRunResult{State: ProgramTemplateRunStopped, Words: name + ": stopped before its checks finished"}
	if run != nil {
		result.Fixed, result.Left, result.Attempts = run.fixed, run.left, run.attempts
		result.Checks = slices.Clone(run.checks)
		result.Refusals = slices.Concat(run.refusals, run.outward)
		result.Failures = slices.Clone(run.failures)
		result.Notes = slices.Clone(run.notes)
		result.Standing = slices.Clone(run.standing)
		if run.score != nil {
			score := *run.score
			result.Score = &score
		}
	}
	switch problem := templateProblemWords(err); {
	case problem != "":
		result.State, result.Words = ProgramTemplateRunBroken, problem
	case err == nil && run != nil && run.tree == nil && run.left != 0 && run.unproved != "":
		result.State, result.Words = ProgramTemplateRunQuiet, fmt.Sprintf("%s: 0 fixed, %d left; no fix can be proved here: %s", name, run.left, run.unproved)
	case err == nil && run != nil && run.tree == nil && run.left != 0:
		result.State, result.Words = ProgramTemplateRunQuiet, fmt.Sprintf("%s: 0 fixed, %d left, each with a question for you", name, run.left)
	case err == nil && run != nil && run.tree == nil:
		result.State, result.Words = ProgramTemplateRunQuiet, name+": nothing to fix; checks pass"
		failing := []string{}
		for _, check := range result.Checks {
			if check.State == "findings" {
				// the repository's own suite, which is no finding of the template's
				failing = append(failing, fmt.Sprintf("%s %d", check.Name, check.Left))
			}
		}
		if len(failing) != 0 {
			result.Words = name + ": nothing of its own to fix; still failing: " + strings.Join(failing, ", ")
		}
	case err == nil && run != nil:
		result.State, result.Words = ProgramTemplateRunPassed, fmt.Sprintf("%s: %d fixed, %d left; checks pass", name, run.fixed, run.left)
		if run.review.failed() {
			// the person's to send or to leave (§49.8)
			result.State = ProgramTemplateRunHeld
		}
	case run != nil && len(run.refusals) >= 2:
		result.State, result.Words = ProgramTemplateRunRefused, name+": two changes refused; nothing was pushed"
	case run != nil && run.ended && run.failed != "":
		result.State, result.Words = ProgramTemplateRunFailed, "Check failed: "+run.failed
	case run != nil && run.ended:
		result.State, result.Words = ProgramTemplateRunFailed, fmt.Sprintf("%s: none of %d attempts passed; nothing was pushed", name, run.attempts)
	case templateStopWords(err) != "":
		result.Words = name + ": " + templateStopWords(err)
	}
	if run != nil && err == nil && run.proposed != 0 {
		result.Words = fmt.Sprintf("%s: %d properties added; checks pass", name, run.proposed)
	}
	if run != nil && err == nil && run.tree != nil && run.review.failed() {
		result.Words = name + ": " + templateReviewFailed + strings.TrimPrefix(result.Words, name)
	}
	for _, note := range result.Notes {
		// a quiet target's own account, and a crash that didn't come back, never "no bugs" (§41.17)
		if (note.Kind == ProgramTemplateNoteQuiet || note.Kind == ProgramTemplateNoteFlaky) && (result.State == ProgramTemplateRunQuiet || result.State == ProgramTemplateRunPassed) {
			result.Words += "; " + note.Text
		}
	}
	if result.Score != nil && (result.State == ProgramTemplateRunQuiet || result.State == ProgramTemplateRunPassed) {
		result.Words += fmt.Sprintf("; mutation score %d%%", result.Score.Percent())
	}
	paused := []string{}
	for _, check := range result.Checks {
		if check.State == "paused" {
			paused = append(paused, check.Name)
		}
	}
	if len(paused) != 0 && result.State != ProgramTemplateRunBroken && result.State != ProgramTemplateRunStopped {
		result.Words += "; paused: " + strings.Join(paused, ", ")
	}
	return result
}

// The result, its words read whole by redact: the record keeps them, and of a value across the cut that encode makes no
// later reader could tell the beginning. A check, a rule and a place name what later runs look for, so they stay.
func (self *ProgramTemplateRunResult) redacted(redact func(text string) string) *ProgramTemplateRunResult {
	if self == nil {
		return nil
	}
	result := *self
	texts := func(list []string) []string {
		list = slices.Clone(list)
		for i := range list {
			list[i] = redact(list[i])
		}
		return list
	}
	result.Words, result.Refusals, result.Failures = redact(self.Words), texts(self.Refusals), texts(self.Failures)
	result.Reports, result.Notes = slices.Clone(self.Reports), slices.Clone(self.Notes)
	for i := range result.Reports {
		result.Reports[i].Words = redact(result.Reports[i].Words)
	}
	for i := range result.Notes {
		result.Notes[i].Text, result.Notes[i].Reason = redact(result.Notes[i].Text), redact(result.Notes[i].Reason)
	}
	// a verdict's words have bounds a record is read by (ParseHarnessReviewVerdict), which a marker longer than its value
	// may pass
	within := func(text string) string {
		words, most := redact(text), utf8.RuneCountInString(text)
		if utf8.RuneCountInString(words) <= most {
			return words
		}
		return string([]rune(words)[:most])
	}
	result.Delivery, result.Changes = self.Delivery.clone(), self.Changes.clone()
	for _, delivery := range []*ProgramTemplateRunDelivery{result.Delivery, result.Changes} {
		if delivery == nil {
			continue
		}
		delivery.Title = redact(delivery.Title)
		for i := range delivery.Findings {
			delivery.Findings[i].Text = redact(delivery.Findings[i].Text)
		}
		if delivery.Review != nil {
			for i := range delivery.Review.Verdict.Reasons {
				reason := &delivery.Review.Verdict.Reasons[i]
				reason.Finding, reason.Evidence = within(reason.Finding), within(reason.Evidence)
			}
		}
	}
	return &result
}

// The result with its words redacted for record, whose writer seals an entry as it is given.
func (self *ProgramTemplateRunResult) redactedFor(record *SidecarRecord) *ProgramTemplateRunResult {
	redactor := record.exportRedactor(nil)
	if redactor == nil {
		return self
	}
	return self.redacted(func(text string) string {
		words, _ := redactor.RedactKind(RecordKindProgramSchedule, []byte(text))
		return string(words)
	})
}

// The result as its record holds it: every text on one line and within its length, every list within its count, and
// the whole within its bytes, the findings that stand, the notes and then the failures giving way first.
func (self *ProgramTemplateRunResult) encode(settings *ProgramSettings) ([]byte, error) {
	if self == nil {
		return nil, nil
	}
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if settings.TemplateResultMaxByteCount <= 0 {
		return nil, nil
	}
	limit, most := settings.TemplateResultTextMaxCharCount, max(settings.TemplateResultListMaxCount, 0)
	result := *self
	result.Words = templateResultText(result.Words, limit)
	result.Millis = max(result.Millis, 0)
	texts := func(list []string) []string {
		list = slices.Clone(list[:min(len(list), most)])
		for i := range list {
			list[i] = templateResultText(list[i], limit)
		}
		return list
	}
	result.Refusals, result.Failures = texts(self.Refusals), texts(self.Failures)
	result.Checks = slices.Clone(self.Checks[:min(len(self.Checks), most)])
	for i := range result.Checks {
		result.Checks[i].Name = templateResultText(result.Checks[i].Name, limit)
	}
	result.Notes = slices.Clone(self.Notes[:min(len(self.Notes), most)])
	result.Reports = slices.Clone(self.Reports[:min(len(self.Reports), most)])
	for i := range result.Reports {
		result.Reports[i].Words = templateResultText(result.Reports[i].Words, limit)
	}
	result.Delivery, result.Changes = self.Delivery.clone(), self.Changes.clone()
	delivered := slices.DeleteFunc([]*ProgramTemplateRunDelivery{result.Delivery, result.Changes}, func(delivery *ProgramTemplateRunDelivery) bool { return delivery == nil })
	for _, delivery := range delivered {
		delivery.Title = templateResultText(delivery.Title, limit)
		for i := range delivery.Findings {
			delivery.Findings[i].Text = templateResultText(delivery.Findings[i].Text, limit)
		}
	}
	for i := range result.Notes {
		note := &result.Notes[i]
		note.Rule, note.Place = templateResultText(note.Rule, limit), templateResultText(note.Place, limit)
		note.Text, note.Reason = templateResultText(note.Text, limit), templateResultText(note.Reason, limit)
	}
	for {
		// an empty list and none are one record
		if len(result.Checks) == 0 {
			result.Checks = nil
		}
		if len(result.Refusals) == 0 {
			result.Refusals = nil
		}
		if len(result.Failures) == 0 {
			result.Failures = nil
		}
		if len(result.Notes) == 0 {
			result.Notes = nil
		}
		if len(result.Reports) == 0 {
			result.Reports = nil
		}
		raw, err := programCanonicalJson(&result)
		if err != nil {
			return nil, err
		}
		if len(raw) <= settings.TemplateResultMaxByteCount {
			return raw, nil
		}
		// the branch and the pull request are what the next run goes on from, so they stay, without the tools' words
		texts := false
		for _, delivery := range delivered {
			texts = texts || delivery.Review != nil && delivery.Review.cut(limit)
			for i := range delivery.Findings {
				texts = texts || delivery.Findings[i].Text != ""
				delivery.Findings[i].Text = ""
			}
		}
		switch {
		case texts:
		case result.Standing != nil:
			// a part of them would close the questions about the rest
			result.Standing = nil
		case len(result.Notes) != 0:
			result.Notes = result.Notes[:len(result.Notes)-1]
		case len(result.Failures) != 0:
			result.Failures = result.Failures[:len(result.Failures)-1]
		case len(result.Checks) != 0:
			result.Checks = result.Checks[:len(result.Checks)-1]
		case len(result.Refusals) != 0:
			result.Refusals = result.Refusals[:len(result.Refusals)-1]
		case len(result.Reports) != 0:
			// a rule whose report fell out is measured again
			result.Reports = result.Reports[:len(result.Reports)-1]
		case result.Practice != nil:
			// the tasks themselves are in the pull request and the repository
			result.Practice = nil
		default:
			return nil, ErrProgramInvalid
		}
	}
}

// A copy that shares no list with the run's.
func (self *ProgramTemplateRunResult) clone() ProgramTemplateRunResult {
	result := *self
	result.Checks, result.Notes, result.Standing = slices.Clone(self.Checks), slices.Clone(self.Notes), slices.Clone(self.Standing)
	result.Refusals, result.Failures = slices.Clone(self.Refusals), slices.Clone(self.Failures)
	result.Reports, result.Practice = slices.Clone(self.Reports), self.Practice.clone()
	if self.Score != nil {
		score := *self.Score
		result.Score = &score
	}
	result.Delivery, result.Changes = self.Delivery.clone(), self.Changes.clone()
	if self.Ended != nil {
		ended := *self.Ended
		result.Ended = &ended
	}
	if self.ChangesEnded != nil {
		ended := *self.ChangesEnded
		result.ChangesEnded = &ended
	}
	if self.Install != nil {
		install := *self.Install
		result.Install = &install
	}
	return result
}

// Reads a record's result, nil for one that isn't exactly what a runner writes: past the limit, not canonical, or with
// a state, a count or a note no run has.
func programTemplateRunResult(raw []byte, settings *ProgramSettings) *ProgramTemplateRunResult {
	if settings == nil {
		settings = DefaultProgramSettings()
	}
	if len(raw) == 0 || len(raw) > settings.TemplateResultMaxByteCount {
		return nil
	}
	result := &ProgramTemplateRunResult{}
	if json.Unmarshal(raw, result) != nil {
		return nil
	}
	encoded, err := programCanonicalJson(result)
	if err != nil || string(encoded) != string(raw) || result.Words == "" || !programPlainText(result.Words, false) ||
		result.Fixed < 0 || result.Left < 0 || result.Attempts < 0 || result.Millis < 0 {
		return nil
	}
	if !slices.Contains([]string{ProgramTemplateRunQuiet, ProgramTemplateRunPassed, ProgramTemplateRunFailed, ProgramTemplateRunRefused, ProgramTemplateRunBroken, ProgramTemplateRunStopped, ProgramTemplateRunHeld}, result.State) || result.Delivery != nil && !result.Delivery.valid() || result.Changes != nil && !result.Changes.valid() || !result.Ended.valid() || !result.Practice.valid() || !result.ChangesEnded.valid() || !result.Install.valid() {
		return nil
	}
	for _, note := range result.Notes {
		if note.Text == "" || !slices.Contains([]string{ProgramTemplateNoteQuestion, ProgramTemplateNoteFlaky, ProgramTemplateNoteQuiet, ProgramTemplateNoteOwner, ProgramTemplateNoteChanges, ProgramTemplateNoteUnmeasured}, note.Kind) {
			return nil
		}
	}
	for i := range result.Reports {
		if !result.Reports[i].valid() {
			return nil
		}
	}
	return result
}

// Whether next may follow previous with the run result it holds. A new claim starts without one, the claimed run's end
// may add its own, and every other version carries what the one before it had.
func programResultFollows(previous, next *protocol.ProgramScheduleBody) bool {
	had, has := previous.GetLastResultJson(), next.GetLastResultJson()
	same := string(previous.GetLastRunId()) == string(next.GetLastRunId())
	switch next.GetLastOutcome() {
	case ProgramScheduleRunning:
		if !same {
			return len(has) == 0
		}
	case ProgramScheduleCompleted, ProgramScheduleStopped, ProgramScheduleInterrupted, ProgramScheduleStoppedPlanLimit, ProgramScheduleStoppedPlanEnded, ProgramSchedulePausedTimeout:
		if same && len(had) == 0 && next.GetLastOutcome() != previous.GetLastOutcome() {
			return true
		}
	}
	return string(had) == string(has)
}

// The newest result among a schedule's versions, that of the run before while one is going, or nil.
func (self *programScheduleHistory) templateResult(head *programScheduleVersion, settings *ProgramSettings) *ProgramTemplateRunResult {
	for version := head; version != nil; version = self.entries[recordIdOf(version.body.GetReplaces())] {
		if raw := version.body.GetLastResultJson(); len(raw) != 0 {
			return programTemplateRunResult(raw, settings)
		}
		if version.body.GetLastOutcome() != ProgramScheduleRunning && len(version.body.GetLastRunId()) != 0 &&
			!strings.HasPrefix(version.body.GetLastOutcome(), "skipped") {
			// a later run ended and left none
			return nil
		}
	}
	return nil
}

// What the run's meter spent, the difference of its first and last readings.
func (self *ProgramTemplateRunResult) spent(first, last uint64) {
	if last <= first && first <= math.MaxInt64 {
		self.NanoUsd = first - last
	}
}

// Finished work whose keeping was refused or lost is no pass: nothing of it can be delivered.
func (self *ProgramTemplateRunResult) unkept(name string) {
	self.State = ProgramTemplateRunStopped
	self.Words = name + ": its checks passed, but its work couldn't be kept"
}

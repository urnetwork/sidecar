//go:build !ios_extension && !sidecar_http

// What a run proposes about the checks themselves (DESIGN-COMPUTE §41.11, §41.13, §41.15, §41.16). No fix changes a
// check, so each such change goes on a branch and in a pull request of its own, titled "Changes checks:", which the
// person merges or closes and no fix depends on. The Harness writes every line of it:
//
//	quarantine  a test of the CI gate's that failed and passed in one report, and that the run did not fix: a row of
//	            .ur/ci-gate/quarantine.json with its owner, its reason and the day it ends. The test still runs
//	ignore      a surviving mutant the agent left and calls equivalent, with its reason: a row of
//	            .ur/mutation/ignored.json, which covers that mutant on that line's text alone
//	off         a linter that the person's own marks paused, turned off in the repository's golangci-lint settings
//
// Every reader takes the lists from the base commit, so a proposal changes nothing before it is merged. What the person
// declined or closed is not proposed again.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// What a proposal does, as its record and its description say it.
const (
	ProgramTemplateChangeQuarantine = "quarantine"
	ProgramTemplateChangeIgnore     = "ignore"
	ProgramTemplateChangeOff        = "off"
)

const (
	// The mutation template's own list of mutants that no test is asked for, one JSON object a line.
	templateIgnoredPath = ".ur/mutation/ignored.json"
	// What sets the branch of these changes apart from a fix's: ur/ci-gate/checks-20261214.
	templateChangesMark = "checks-"
	// How a day stands in the quarantine.
	templateDayFormat = "2006-01-02"
)

// The linters golangci-lint runs where its settings name none.
var templateStandardLinters = []string{"errcheck", "govet", "ineffassign", "staticcheck", "unused"}

// The settings' own choice of linters to begin with.
var templateLinterDefault = sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(`(?m)^[ \t]+default:[ \t]*([a-z]+)[ \t]*$`) })

// One quarantined test, by the id the CI gate's job knows it by.
type templateQuarantined struct {
	Test    string `json:"test"`
	Owner   string `json:"owner"`
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
}

// Whether the row counts on day, as the gate's job judges it.
func (self *templateQuarantined) holds(day string) bool {
	return self.Test != "" && self.Owner != "" && self.Reason != "" && day != "" && day <= self.Expires
}

// One ignored mutant. Line is the SHA-256, in hex, of its line without the indent.
type templateIgnored struct {
	File   string `json:"file"`
	Mutant string `json:"mutant"`
	Line   string `json:"line"`
	Reason string `json:"reason"`
}

// The day of a run by its schedule, which the quarantine is held to, "" for one without a time.
func templateRunDay(due time.Time) string {
	if due.IsZero() {
		return ""
	}
	return due.UTC().Format(templateDayFormat)
}

// A test one report shows both failed and passed.
type templateFlakyTest struct {
	tool string
	// The id the gate's job knows it by.
	id string
}

// The rows of a list with one JSON object a line, empty for no file. False for a list in any other form, which the job
// reads another way than this does.
func templateListRows(text string) ([]json.RawMessage, bool) {
	rows := []json.RawMessage{}
	if strings.TrimSpace(text) == "" {
		return rows, true
	}
	if json.Unmarshal([]byte(text), &rows) != nil {
		return nil, false
	}
	for _, row := range rows {
		if strings.ContainsAny(string(row), "\r\n") || !strings.HasPrefix(string(row), "{") {
			return nil, false
		}
	}
	return rows, true
}

// The list's text again, a row a line.
func templateListText(rows []json.RawMessage) string {
	if len(rows) == 0 {
		return "[]\n"
	}
	lines := make([]string, len(rows))
	for i, row := range rows {
		lines[i] = "  " + string(row)
	}
	return "[\n" + strings.Join(lines, ",\n") + "\n]\n"
}

// The tests the base commit's quarantine names on day, by the gate's ids.
func templateQuarantine(files map[string]string, day string) map[string]bool {
	rows, _ := templateListRows(files[templateQuarantinePath])
	quiet := map[string]bool{}
	for _, raw := range rows {
		row := &templateQuarantined{}
		if json.Unmarshal(raw, row) == nil && row.holds(day) {
			quiet[row.Test] = true
		}
	}
	return quiet
}

// The mutants the base commit's list names with a reason.
func templateIgnoredMutants(files map[string]string) map[templateIgnored]bool {
	rows, _ := templateListRows(files[templateIgnoredPath])
	ignored := map[templateIgnored]bool{}
	for _, raw := range rows {
		row := templateIgnored{}
		if json.Unmarshal(raw, &row) == nil && row.File != "" && row.Mutant != "" && row.Line != "" && row.Reason != "" {
			row.Reason = ""
			ignored[row] = true
		}
	}
	return ignored
}

// The report with every quarantined test's failure taken as holding nothing. The test still has to be there and run: a
// lost or a skipped one counts as ever.
func (self *templateMachineReport) withoutQuarantined(quiet map[string]bool) {
	for name, passed := range self.tests {
		if passed || self.skips[name] || !quiet[self.ids[name]] {
			continue
		}
		self.tests[name] = true
		self.findings = slices.DeleteFunc(self.findings, func(finding string) bool { return finding == name })
	}
}

// Whether name is one of the checks' files a proposal may change.
func templateChangesPath(name string) bool {
	return slices.Contains([]string{templateQuarantinePath, templateIgnoredPath, ".golangci.yml", ".golangci.yaml"}, name)
}

// A run's proposals over one tree.
type templateChangesList struct {
	files    map[string]string
	findings []ProgramTemplateDeliveredFinding
	refused  map[string]bool
	// How many more it takes.
	room int
}

// What makes two proposals the same.
func (self *ProgramTemplateDeliveredFinding) changeKey() string {
	return self.Change + "\x00" + self.Rule + "\x00" + self.Place
}

// Takes one proposal and the file it writes, unless the person refused it or there is no room.
func (self *templateChangesList) add(finding ProgramTemplateDeliveredFinding, file, text string) {
	if self.refused[finding.changeKey()] || self.room <= len(self.findings) || self.files[file] == text {
		return
	}
	self.files[file] = text
	self.findings = append(self.findings, finding)
}

// Adds row to a list, over what stood there for the same thing.
func (self *templateChangesList) row(finding ProgramTemplateDeliveredFinding, file string, row any, same func(raw json.RawMessage) bool) {
	rows, ok := templateListRows(self.files[file])
	if !ok {
		return
	}
	raw, err := json.Marshal(row)
	if err != nil {
		return
	}
	self.add(finding, file, templateListText(append(slices.DeleteFunc(rows, same), raw)))
}

// The account that owns a quarantined test, for a file anyone who reads the repository sees: an address is cut to the
// name before its "@".
func templateOwnerName(account string) string {
	name, _, _ := strings.Cut(account, "@")
	return templateSuppressReason(name)
}

// Proposes the quarantine of the flaky tests the run left.
func (self *templateChangesList) quarantine(tests []templateFlakyTest, owner string, now time.Time, last time.Duration) {
	if _, installed := self.files[templateQuarantinePath]; !installed || owner == "" || last <= 0 {
		return
	}
	day, expires := now.UTC().Format(templateDayFormat), now.UTC().Add(last).Format(templateDayFormat)
	for _, test := range tests {
		// the job compares ids as text, without reading an escape
		if test.id == "" || strings.ContainsAny(test.id, "\"\\<>&'") || !programPlainText(test.id, false) || templateQuarantine(self.files, day)[test.id] {
			continue
		}
		row := &templateQuarantined{Test: test.id, Owner: owner, Reason: "fails and passes in one run", Expires: expires}
		self.row(ProgramTemplateDeliveredFinding{Check: test.tool, Change: ProgramTemplateChangeQuarantine, Place: test.id,
			Text: fmt.Sprintf("%s; %s owns it until %s, and it still runs", row.Reason, owner, expires)}, templateQuarantinePath, row, func(raw json.RawMessage) bool {
			old := &templateQuarantined{}
			return json.Unmarshal(raw, old) == nil && old.Test == test.id
		})
	}
}

// Proposes the mutants the agent explained as equivalent.
func (self *templateChangesList) ignore(notes []ProgramTemplateRunNote) {
	for _, note := range notes {
		file, _, ok := templatePlaceOf(note.Place)
		reason := templateSuppressReason(note.Reason)
		if note.Kind != ProgramTemplateNoteChanges || !ok || note.Line == "" || reason == "" || !slices.ContainsFunc(strings.Split(self.files[file], "\n"), func(line string) bool {
			return templateLineDigest(line) == note.Line
		}) {
			continue
		}
		row := templateIgnored{File: file, Mutant: note.Rule, Line: note.Line}
		if templateIgnoredMutants(self.files)[row] {
			continue
		}
		row.Reason = reason
		self.row(ProgramTemplateDeliveredFinding{Check: "mutation", Rule: templateDeliveryLine(note.Rule, 80), Change: ProgramTemplateChangeIgnore, Place: note.Place,
			Text: templateAgentSays + reason}, templateIgnoredPath, row, func(json.RawMessage) bool { return false })
	}
}

// Proposes the paused linters turned off. Settings this can't edit in one plain way are the person's to change.
func (self *templateChangesList) off(linters map[string]string) {
	file := ".golangci.yml"
	if _, ok := self.files[file]; !ok {
		file = ".golangci.yaml"
	}
	for _, linter := range slices.Sorted(maps.Keys(linters)) {
		if text, ok := templateLinterOff(self.files[file], linter); ok {
			self.add(ProgramTemplateDeliveredFinding{Check: "golangci-lint", Rule: linter, Change: ProgramTemplateChangeOff, Text: linters[linter]}, file, text)
		}
	}
}

// golangci-lint's settings with one linter off, false where they never turned it on, or do in a way this can't read.
func templateLinterOff(text, linter string) (string, bool) {
	defaults := templateLinterDefault().FindAllStringSubmatch(text, -1)
	if !templateLinterName().MatchString(linter) || 1 < len(defaults) {
		return "", false
	}
	lines := strings.SplitAfter(text, "\n")
	at := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "- "+linter {
			if 0 <= at {
				// two lists name it, and which one turns it on isn't told by its line
				return "", false
			}
			at = i
		}
	}
	standard := slices.Contains(templateStandardLinters, linter)
	if len(defaults) == 1 {
		standard = defaults[0][1] == "all" || defaults[0][1] == "fast" || standard && defaults[0][1] == "standard"
	}
	if at < 0 && !standard {
		return "", false
	}
	if 0 <= at {
		text = strings.Join(slices.Delete(lines, at, at+1), "")
	}
	if standard {
		return templateMergeConfig(text, "linters:\n  disable:\n    - "+linter+"\n")
	}
	_, ok := templateMergeConfig(text, text)
	return text, ok
}

// The linters the person's marks paused, each with its counts in words.
func (self *templateRun) pausedLinters(paused []string) map[string]string {
	linters := map[string]string{}
	for _, rule := range paused {
		for _, check := range self.checks {
			linter := templateCheckLinter(check, rule)
			if linter == "" || check.Tool != "golangci-lint" {
				continue
			}
			linters[linter] = "paused by your marks"
			if index, found := self.health.rule(rule); found {
				counts := self.health.Rules[index].report(false)
				linters[linter] = fmt.Sprintf("%d of its last %d findings marked not useful", counts.NotUseful, counts.Reported)
			}
		}
	}
	return linters
}

// Everything this run proposes over files, up to room.
func (self *templateDelivery) proposals(run *templateRun, result *templateRunResult, files map[string]string, room int) *templateChangesList {
	list := &templateChangesList{files: maps.Clone(files), refused: self.refused, room: room}
	account := ""
	if self.state != nil {
		account = self.state.Account
	}
	list.quarantine(result.flaky, templateOwnerName(account), self.clock.Now(), self.settings.QuarantineTimeout)
	list.ignore(result.notes)
	list.off(run.pausedLinters(result.paused))
	return list
}

// Whether the run has anything to propose, before any host is asked.
func (self *templateRunResult) proposes(run *templateRun) bool {
	return len(self.flaky) != 0 || 0 < len(run.pausedLinters(self.paused)) ||
		slices.ContainsFunc(self.notes, func(note ProgramTemplateRunNote) bool { return note.Kind == ProgramTemplateNoteChanges })
}

// While the checkout is open, after the run's own work: its proposals become a branch of their own over files, the
// default branch's tree. Nothing here holds back the run or its fix, but a lost authority does.
func (self *templateDelivery) changed(ctx context.Context, run *templateRun, work ProgramTemplateRunWorkspace, result *templateRunResult, files map[string]string, outcome *ProgramTemplateRunResult) error {
	if self == nil || result == nil {
		return nil
	}
	return self.offer(ctx, work, files, outcome, result.proposes(run), templateChangesPath, func(tree map[string]string, room int) *templateChangesList {
		return self.proposals(run, result, tree, room)
	})
}

// Keeps what the run proposes on the pull request of its own that no work of the run waits for. proposes says whether there
// is something before a host is asked, own which files such a branch may change, and list the proposals over its tree.
func (self *templateDelivery) offer(ctx context.Context, work ProgramTemplateRunWorkspace, files map[string]string, outcome *ProgramTemplateRunResult, proposes bool, own func(string) bool, list func(tree map[string]string, room int) *templateChangesList) error {
	workspace, ok := work.(templateDeliveryWorkspace)
	if !ok || self.prior == nil && !proposes {
		outcome.Changes = self.prior.clone()
		return nil
	}
	self.objects = workspace.deliveryObjects(self.settings)
	if self.refused == nil {
		self.refused = map[string]bool{}
	}
	stood := self.prior.clone()
	taken, held, err := self.start(ctx, files, func(name string) bool { return !own(name) })
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case err != nil:
		if stood != nil {
			stood.Reason = ProgramTemplateDeliveryUncertain
		}
		outcome.Changes = stood
		return nil
	case held != nil:
		outcome.Changes = held
		return nil
	}
	if self.ended != nil {
		outcome.ChangesEnded = &ProgramTemplateEndedPull{Branch: self.ended.Branch, Pull: self.ended.Pull, Merged: self.merged}
		if !self.merged {
			for i := range self.ended.Findings {
				self.refused[self.ended.Findings[i].changeKey()] = true
			}
		}
	}
	tree := files
	if taken != nil {
		tree = taken
	}
	room, _ := self.room()
	proposed := list(tree, room)
	outcome.Changes = self.prior.clone()
	if len(proposed.findings) == 0 && !self.unasked() {
		return nil
	}
	kept, err := self.keep(ctx, proposed.files, proposed.findings)
	if err != nil {
		if ctx.Err() == nil {
			outcome.Words += "; " + self.words.unkept()
		}
		return ctx.Err()
	}
	outcome.Changes = kept
	return nil
}

// The newest "Changes checks:" pull request among a schedule's versions, nil for none open, and every proposal the
// person declined or closed.
func (self *programScheduleHistory) templateProposed(head *programScheduleVersion, settings *ProgramSettings) (*ProgramTemplateRunDelivery, map[string]bool) {
	var open *ProgramTemplateRunDelivery
	refused, closed, done := map[string]bool{}, map[string]bool{}, false
	for version := head; version != nil; version = self.entries[recordIdOf(version.body.GetReplaces())] {
		raw := version.body.GetLastResultJson()
		if len(raw) == 0 {
			continue
		}
		result := programTemplateRunResult(raw, settings)
		if result == nil {
			continue
		}
		if held := result.Changes; held != nil {
			pushed := self.templatePushed(version, held, settings, func(result *ProgramTemplateRunResult) *ProgramTemplateRunDelivery { return result.Changes })
			if !done {
				open = pushed
			}
			done = true
			if pushed != held {
				// what the person declined to add to it
				for i := range held.Findings {
					if key := held.Findings[i].changeKey(); !slices.ContainsFunc(pushed.Findings, func(finding ProgramTemplateDeliveredFinding) bool { return finding.changeKey() == key }) {
						refused[key] = true
					}
				}
			}
			if held.Pull == "" && held.Reason == ProgramTemplateDeliveryDeclined || closed[held.Branch] {
				for i := range held.Findings {
					refused[held.Findings[i].changeKey()] = true
				}
				delete(closed, held.Branch)
			}
		}
		if ended := result.ChangesEnded; ended != nil {
			done = true
			if !ended.Merged {
				closed[ended.Branch] = true
			}
		}
	}
	return open, refused
}

// The person's taps, once the workspace is closed: the fix's and the proposal's are two requests, and neither waits for
// the other.
func (self *ProgramScheduledStart) finishTemplate(ctx context.Context) error {
	if self.result == nil {
		return nil
	}
	places := []struct {
		delivery *templateDelivery
		kept     **ProgramTemplateRunDelivery
	}{{delivery: self.delivery, kept: &self.result.Delivery}, {delivery: self.changes, kept: &self.result.Changes}}
	results, errs := make([]*ProgramTemplateRunDelivery, len(places)), make([]error, len(places))
	// where each stands as its runner knows it, which is what the run's end says if the runner stops first
	stands := []*ProgramTemplateRunDelivery{self.result.Delivery, self.result.Changes}
	var standsLock sync.Mutex
	stand := func(changes map[int]*ProgramTemplateRunDelivery) error {
		if self.keeps == nil {
			return nil
		}
		standsLock.Lock()
		defer standsLock.Unlock()
		for i, delivery := range changes {
			stands[i] = delivery.clone()
		}
		cut := self.result.clone()
		cut.Delivery, cut.Changes = stands[0], stands[1]
		for _, delivery := range stands {
			if delivery != nil && delivery.words() != "" {
				cut.Words += "; " + delivery.words()
			}
		}
		cut.Words += "; " + programRunCutOff
		return self.keeps(ProgramScheduleStopped, &cut)
	}
	asks := map[int]*ProgramTemplateRunDelivery{}
	for i, place := range places {
		if place.delivery != nil && place.delivery.built != nil && *place.kept != nil {
			asks[i] = (*place.kept).clone()
			asks[i].Reason = ProgramTemplateDeliveryUncertain
		}
	}
	if len(asks) != 0 {
		if err := stand(asks); err != nil {
			// a push that no record could name afterwards isn't asked for: the branch is kept for the next run
			return err
		}
	}
	var asking sync.WaitGroup
	for i, place := range places {
		if asks[i] == nil {
			continue
		}
		kept := *place.kept
		// what can't be kept from here on stays uncertain there, and the next run reads it at the host
		place.delivery.landed = func(delivery *ProgramTemplateRunDelivery) {
			_ = stand(map[int]*ProgramTemplateRunDelivery{i: delivery})
		}
		asking.Go(func() {
			results[i], errs[i] = place.delivery.propose(ctx, kept)
			if results[i] != nil && errs[i] == nil {
				_ = stand(map[int]*ProgramTemplateRunDelivery{i: results[i]})
			}
		})
	}
	asking.Wait()
	for i, place := range places {
		if results[i] == nil {
			continue
		}
		if errs[i] != nil && !errors.Is(errs[i], ErrProgramSchedulePausedTimeout) {
			results[i].Reason = ProgramTemplateDeliveryUncertain
		}
		*place.kept = results[i]
		if words := results[i].words(); words != "" {
			self.result.Words += "; " + words
		}
	}
	return errors.Join(errs...)
}

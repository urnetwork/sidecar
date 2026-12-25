//go:build !ios_extension && !sidecar_http

// The fuzzing of a Property tests and fuzzing run (DESIGN-COMPUTE §41.17):
//
//	targets   the fuzz targets the repository has, by the form each language gives them
//	budget    each target the same share, 10 minutes at most and 60 minutes a run, and never past the run's own end;
//	          a target nothing is left for isn't started
//	crash     its minimized input is replayed three times: 3 of 3 is a finding to fix, less is a flaky crash that waits
//	          for the person with its hit count, and so is one whose replays on the fix don't end in their time (K-117)
//	quiet     the time it took and when coverage stopped growing, never "no bugs"
//
// The release's row holds the whole command. The runner fills in the target, its seconds and an input, and nothing a
// repository or an agent wrote can add a word to it. The command says what happened in lines of its own, "ur-fuzz ...".
package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The words of a fuzz row's command the runner fills in.
const (
	templateFuzzSeconds = "{seconds}"
	templateFuzzInput   = "{input}"
	templateFuzzPackage = "{package}"
	templateFuzzTarget  = "{target}"
)

// How often a row's command runs a crash's input again, as its evidence holds it.
const templateFuzzReplays = 3

// Where an API row finds the base commit's own copy of the repository, beside the work it reads.
const templateApiBase = ".ur-base"

// One fuzz target of a repository: its package's directory where the language has one, and its name there.
type templateTarget struct {
	pkg, name string
}

// The target as a person reads it.
func (self templateTarget) String() string {
	if self.pkg == "" || self.pkg == "." {
		return self.name
	}
	return self.pkg + "/" + self.name
}

// One crash that came back 3 times of 3, by its row, its target and its minimized input.
type templateCrash struct {
	target templateTarget
	name   string
	input  []byte
	hits   int
	took   time.Duration
	flat   time.Duration
	// What its target was fuzzed for, which each replay on the work may take.
	budget time.Duration
	// Its replays on the work didn't end in their time, so nothing counts as its fix (K-117).
	flaky bool
}

// A name that is one word of a command and no flag of one.
var templateTargetWord = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_./-]*$`)
})

// How each language declares a target: a function of its tests', or a file of its own.
var (
	templateGoTarget = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`(?m)^func (Fuzz(?:[A-Z_0-9]\w*)?)\(\w+ \*testing\.F\)`)
	})
	templateRustTarget = sync.OnceValue(func() *regexp.Regexp {
		return regexp.MustCompile(`^fuzz/fuzz_targets/(\w+)\.rs$`)
	})
)

// Whether a file is a dependency's or a build's, and no source of the repository's own.
func templateVendored(name string) bool {
	directory := "/" + path.Dir(name) + "/"
	return slices.ContainsFunc([]string{"/vendor/", "/node_modules/", "/target/", "/.venv/"}, func(part string) bool { return strings.Contains(directory, part) })
}

// The repository's fuzz targets in one language, by name.
func templateTargets(language string, files map[string]string) []templateTarget {
	var targets []templateTarget
	for _, name := range slices.Sorted(maps.Keys(files)) {
		if !templatePath(name) || templateVendored(name) {
			continue
		}
		var found []templateTarget
		switch language {
		case "Go":
			if strings.HasSuffix(name, "_test.go") {
				for _, match := range templateGoTarget().FindAllStringSubmatch(files[name], -1) {
					found = append(found, templateTarget{pkg: path.Dir(name), name: match[1]})
				}
			}
		case "Rust":
			if match := templateRustTarget().FindStringSubmatch(name); match != nil {
				found = append(found, templateTarget{name: match[1]})
			}
		case "Python":
			if path.Ext(name) == ".py" && strings.Contains(files[name], "atheris.Fuzz()") {
				found = append(found, templateTarget{name: name})
			}
		case "TypeScript and JavaScript":
			if base := path.Base(name); strings.HasSuffix(base, ".fuzz.js") || strings.HasSuffix(base, ".fuzz.cjs") || strings.HasSuffix(base, ".fuzz.mjs") {
				found = append(found, templateTarget{name: name})
			}
		}
		for _, target := range found {
			if templateTargetWord().MatchString(target.name) && (target.pkg == "" || target.pkg == "." || templateTargetWord().MatchString(target.pkg)) {
				targets = append(targets, target)
			}
		}
	}
	return targets
}

// Each target's share of the run's fuzzing: the settings' time for one, less where more targets share the hour, and
// never past what is left. Zero starts nothing.
func (self *ProgramSettings) templateFuzzBudget(remaining time.Duration, targets int) time.Duration {
	if remaining <= 0 || targets <= 0 {
		return 0
	}
	share := max(self.TemplateFuzzRunTimeout/time.Duration(targets), self.TemplateFuzzTargetMinTimeout)
	return max(0, min(remaining, self.TemplateFuzzTargetTimeout, share)).Truncate(time.Second)
}

// A row's command for one target, with seconds to fuzz or an input to replay.
func templateStep(check ProgramTemplateCheck, target templateTarget, seconds int, input string) ProgramTemplateCheck {
	filled := templateGuestCheck(check)
	for i, word := range filled.Command {
		switch word {
		case templateFuzzSeconds:
			filled.Command[i] = strconv.Itoa(seconds)
		case templateFuzzInput:
			filled.Command[i] = input
		case templateFuzzPackage:
			filled.Command[i] = target.pkg
		case templateFuzzTarget:
			filled.Command[i] = target.name
		}
	}
	return filled
}

// Whether check is a release row with nothing but its own places filled in, each by a word of its kind: a positive time,
// a target's name, and an input that is a name and base64.
func templateStepOf(allowed, check ProgramTemplateCheck) bool {
	if allowed.Reader != templateFuzzReader || len(allowed.Command) != len(check.Command) {
		return false
	}
	for i, word := range allowed.Command {
		value := check.Command[i]
		switch word {
		case templateFuzzSeconds:
			seconds, err := strconv.Atoi(value)
			if err != nil || seconds < 0 {
				return false
			}
		case templateFuzzInput:
			if name, input, ok := strings.Cut(value, ":"); value != "" {
				if !ok || !templateTargetWord().MatchString(name) || strings.Contains(name, "/") {
					return false
				}
				if _, err := base64.StdEncoding.DecodeString(input); err != nil {
					return false
				}
			}
		case templateFuzzPackage:
			if value != "." && (!templatePath(value) || !templateTargetWord().MatchString(value)) {
				return false
			}
		case templateFuzzTarget:
			if !templatePath(value) || !templateTargetWord().MatchString(value) {
				return false
			}
		default:
			if value != word {
				return false
			}
		}
	}
	check.Command = allowed.Command
	return reflect.DeepEqual(allowed, check)
}

// What one target's command said.
type templateFuzzReport struct {
	hits     int
	name     string
	input    []byte
	replays  []bool
	took     time.Duration
	flat     time.Duration
	measured bool
}

// Reads the command's own lines. One that never came to its end proves nothing, whatever it said before.
func templateReadFuzz(data []byte) (*templateFuzzReport, error) {
	report := &templateFuzzReport{}
	offset, best, ended := time.Duration(0), int64(-1), false
	for line := range bytes.Lines(data) {
		text, ours := strings.CutPrefix(strings.TrimSpace(string(line)), "ur-fuzz ")
		if !ours {
			// the target's own output
			continue
		}
		if ended {
			return nil, errTemplateReport
		}
		words := strings.Fields(text)
		switch {
		case len(words) == 2 && words[0] == "from":
			seconds, err := strconv.Atoi(words[1])
			if err != nil || seconds < 0 {
				return nil, errTemplateReport
			}
			offset = time.Duration(seconds) * time.Second
		case len(words) == 3 && words[0] == "at":
			elapsed, err := time.ParseDuration(words[1])
			covered, countErr := strconv.ParseInt(words[2], 10, 64)
			if err != nil || countErr != nil || elapsed < 0 || covered < 0 {
				return nil, errTemplateReport
			}
			report.measured = true
			if best < covered {
				if best >= 0 {
					report.flat = offset + elapsed
				}
				best = covered
			}
		case len(words) == 3 && words[0] == "hit":
			input, err := base64.StdEncoding.DecodeString(words[2])
			if err != nil || !templateTargetWord().MatchString(words[1]) || strings.Contains(words[1], "/") {
				return nil, errTemplateReport
			}
			if report.hits == 0 {
				report.name, report.input = words[1], input
			}
			report.hits++
		case len(words) == 2 && words[0] == "replay" && (words[1] == "pass" || words[1] == "fail"):
			report.replays = append(report.replays, words[1] == "pass")
		case len(words) == 2 && words[0] == "end":
			seconds, err := strconv.Atoi(words[1])
			if err != nil || seconds < 0 {
				return nil, errTemplateReport
			}
			report.took, ended = time.Duration(seconds)*time.Second, true
		default:
			return nil, errTemplateReport
		}
	}
	if !ended || report.hits != 0 && len(report.replays) != 3 {
		return nil, errTemplateReport
	}
	report.flat = min(report.flat, report.took)
	return report, nil
}

// The evidence of what one target came to, whose own words a person reads.
func (self *templateFuzzReport) evidence(target templateTarget) ProgramTemplateFuzzEvidence {
	evidence := ProgramTemplateFuzzEvidence{Target: target.String(), Hits: self.hits, Cpu: self.took, CoverageFlatSince: self.flat}
	for i := range min(len(self.replays), len(evidence.Reproduced)) {
		// a replay that fails is the crash again
		evidence.Reproduced[i] = !self.replays[i]
	}
	return evidence
}

// Whether every replay crashed.
func (self *templateFuzzReport) reproduced() bool {
	return self.hits != 0 && !slices.Contains(self.replays, true)
}

// Runs one filled row: seconds of fuzzing, or an input's three replays, each at most budget.
func (self *templateRun) fuzzStep(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, target templateTarget, budget time.Duration, input string) (*templateFuzzReport, error) {
	seconds, more := int(budget/time.Second), budget
	if input != "" {
		seconds, more = 0, templateFuzzReplays*budget
	}
	output, exit, err := self.startRow(ctx, tree, templateStep(check, target, seconds, input), more)
	if err != nil {
		return nil, err
	}
	report, err := templateReadFuzz(output)
	if err != nil || exit != 0 || input != "" && (report.hits != 0 || len(report.replays) != templateFuzzReplays) || input == "" && report.hits == 0 && len(report.replays) != 0 {
		return nil, &templateBrokenCheck{tool: check.Tool}
	}
	return report, nil
}

// Fuzzes every target the base has, for a row. Each reproduced crash becomes a finding, kept with its input so the work
// that fixes it is replayed on that input. Every other target leaves a note.
func (self *templateRun) fuzz(ctx context.Context, row int) (*templateMachineReport, error) {
	check := self.checks[row]
	report := &templateMachineReport{}
	// every language's targets share the run's hour, so the first row's can't take what the last row's need
	sharing := 0
	for _, other := range self.checks {
		if other.Reader == templateFuzzReader {
			sharing += len(templateTargets(other.Language, self.guard.base))
		}
	}
	for _, target := range templateTargets(check.Language, self.guard.base) {
		remaining := self.settings.TemplateFuzzRunTimeout - self.fuzzed
		if deadline, ok := ctx.Deadline(); ok {
			// half of what is left stays for the fix and its checks
			remaining = min(remaining, deadline.Sub(RealClock{}.Now())/2)
		}
		budget := self.settings.templateFuzzBudget(remaining, sharing)
		if budget < time.Second {
			self.notes = append(self.notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteQuiet, Rule: check.Tool, Place: target.String(),
				Text: fmt.Sprintf("%s: not fuzzed; %d of %d targets took the run's time", target, self.fuzzedTargets, sharing)})
			continue
		}
		result, err := self.fuzzStep(ctx, self.guard.base, check, target, budget, "")
		if err != nil {
			return nil, err
		}
		self.fuzzed += max(result.took, 0)
		self.fuzzedTargets++
		if result.reproduced() {
			crash := templateCrash{target: target, name: result.name, input: result.input, hits: result.hits, took: result.took, flat: result.flat, budget: budget}
			self.crashes[row] = append(self.crashes[row], crash)
			report.findings = append(report.findings, crash.finding())
			continue
		}
		text, _ := result.evidence(target).outcome(nil)
		note := ProgramTemplateRunNote{Kind: ProgramTemplateNoteQuiet, Rule: check.Tool, Place: target.String(), Text: text}
		if result.hits != 0 {
			note.Kind = ProgramTemplateNoteFlaky
		} else if !result.measured {
			note.Text = fmt.Sprintf("%s: %g CPU-minutes, coverage not reported", target, result.took.Minutes())
		}
		self.notes = append(self.notes, note)
	}
	return report, nil
}

// The finding as the agent reads it: the target, and the input as the bytes to commit.
func (self templateCrash) finding() string {
	return fmt.Sprintf("%s: crash reproduced 3 of 3, %d hits, input %s: base64 %s", self.target, self.hits, self.name, base64.StdEncoding.EncodeToString(self.input))
}

// Replays each crash's input on the work. One that still fails, or whose target is gone, is the same finding still there.
func (self *templateRun) refuzz(ctx context.Context, row int, tree map[string]string) (*templateMachineReport, error) {
	check := self.checks[row]
	report := &templateMachineReport{}
	targets := templateTargets(check.Language, tree)
	for i := range self.crashes[row] {
		crash := &self.crashes[row][i]
		if crash.flaky || !slices.Contains(targets, crash.target) {
			report.findings = append(report.findings, crash.finding())
			continue
		}
		result, err := self.replay(ctx, tree, check, crash)
		if err != nil {
			return nil, err
		}
		if crash.flaky || slices.Contains(result.replays, false) {
			report.findings = append(report.findings, crash.finding())
		}
	}
	return report, nil
}

// Waits for a crash's three replays on the work, each at most its target's budget, beside the row's own time to build
// it (K-117). Past that the crash is flaky: it is filed with its hit count, and nothing counts as its fix.
func (self *templateRun) replay(ctx context.Context, tree map[string]string, check ProgramTemplateCheck, crash *templateCrash) (*templateFuzzReport, error) {
	clock, limit := clockOrReal(self.clock), time.Duration(check.Seconds)*time.Second+templateFuzzReplays*crash.budget
	wait := &HarnessWait{Row: "K-117", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsCall, On: "a crash's replays on the fix", Deadline: clock.Now().Add(limit)}
	result, err := waitForWork(ctx, clock, wait, func(ctx context.Context) (*templateFuzzReport, error) {
		return self.fuzzStep(ctx, tree, check, crash.target, crash.budget, crash.name+":"+base64.StdEncoding.EncodeToString(crash.input))
	})
	// the row's own limit is the same time, so either may end it first
	if err != nil && ctx.Err() == nil && !clock.Now().Before(wait.Deadline) {
		crash.flaky = true
		self.notes = append(self.notes, ProgramTemplateRunNote{Kind: ProgramTemplateNoteFlaky, Rule: check.Tool, Place: crash.target.String(),
			Text: fmt.Sprintf("Flaky crash in %s: not replayed on a fix in %s, %d hits", crash.target, limit, crash.hits)})
		return nil, nil
	}
	return result, err
}

// How many crashes the run filed as flaky after it had taken them for findings.
func (self *templateRun) flakyCrashes() int {
	count := 0
	for _, crashes := range self.crashes {
		for _, crash := range crashes {
			if crash.flaky {
				count++
			}
		}
	}
	return count
}

// The evidence for every crash the work fixed: its input is committed where the repository's own tests replay it. Go
// reads the input's file itself; elsewhere it is the test that failed before the fix, which holds it.
func (self *templateRun) crashEvidence(tree map[string]string, candidate []*templateMachineReport, witness map[string]bool) []ProgramTemplateFuzzEvidence {
	var evidence []ProgramTemplateFuzzEvidence
	for _, row := range slices.Sorted(maps.Keys(self.crashes)) {
		for _, crash := range self.crashes[row] {
			if slices.Contains(candidate[row].findings, crash.finding()) {
				continue
			}
			fixed := ProgramTemplateFuzzEvidence{Target: crash.target.String(), Hits: crash.hits, Reproduced: [3]bool{true, true, true}, Cpu: crash.took, CoverageFlatSince: crash.flat, Replays: true}
			if self.checks[row].Language == "Go" {
				directory := path.Join(crash.target.pkg, "testdata/fuzz", crash.target.name)
				for name, text := range tree {
					if _, stood := self.guard.base[name]; !stood && path.Dir(name) == directory && text == string(crash.input) {
						fixed.Regression = name
					}
				}
			} else {
				fixed.Regression = templateWitnessFile(self.guard.base, tree, witness)
			}
			evidence = append(evidence, fixed)
		}
	}
	return evidence
}

// The file of the work that holds a test which failed on the base, "" where none does.
func templateWitnessFile(base, tree map[string]string, witness map[string]bool) string {
	for _, name := range slices.Sorted(maps.Keys(tree)) {
		if tree[name] == base[name] {
			continue
		}
		for test, failed := range witness {
			// a suite's id ends with the test's own name, whatever it puts before it
			short := test[strings.LastIndexAny(test, "/.: ")+1:]
			if failed && short != "" && strings.Contains(tree[name], short) && !strings.Contains(base[name], short) {
				return name
			}
		}
	}
	return ""
}

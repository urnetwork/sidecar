// Measures what smtpproof's tests would notice. It takes one thing at a time out of the circuits, the edge's
// gate and what they rest on, a constraint, a refusal, one alternative of a refusal, a bound, a public value
// or an update of the gate's state, runs the tests that come to that place, and lists what no test missed.
// testdata/mutations/table.md is the other half: there a witness is broken and each check must refuse it.
//
//	mutate -out <directory> [-for 9m] [-workers 3] [-only <group or file>] [-aside <tests>] [-tags sidecar_testhooks]
//	       [-package voleattack]
//	mutate -out <directory> -rules
//
// Run it in smtpproof/. A run that -for ends leaves what it measured in the directory, and the next goes on
// from there. A changed source starts over; where only tests changed, what was noticed stands, and the rest
// is measured again with the tests that are new. It writes mutants.json, results.json and report.md. The
// mutations are found in the sources, so a changed set of circuits is measured by the same command.
//
// -aside leaves out tests that take longer than a run may, separated by commas, and the report names them. What
// it then lists as not noticed is what the other tests didn't notice.
//
// -package names another package of the module whose tests judge the mutations, relative to smtpproof/:
// voleattack holds the attacks on the proof system, so `-package voleattack -only "proof system"` measures what
// they notice of zk/vole. A measurement directory belongs to one package.
//
// A circuit is also held by its digest and its size, which notice any change and say nothing of what it
// broke. Those tests run last, and what they alone noticed is counted apart: once a circuit is changed on
// purpose and the digests are written again, they no longer notice it.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Tests that hold a circuit to a digest, a size or a cost, or the documents to the code.
var fingerprintTests = regexp.MustCompile(`^(TestShapeDigestsAreThisBuilds|TestABuildWhoseTableNamesAnotherDigestRefusesTheShape|TestProductionShapesFillOneDomain|TestSpecMdNamesEveryProductionShape|.*(Sizes|Cost|Costs|Budget)(Are|Is)?(SpecMds?)?|TestCompressGadgetMatchesTheReferenceAndItsBudget)$`)

type mutateSettings struct {
	// Tests that took less than this together run in one process, and a slower one alone.
	batchTime time.Duration
	// A mutated run is ended past this many times what its tests took, and past the least below: a mutation
	// may make one wait forever.
	timeoutFactor  int
	timeoutMinimum time.Duration
	// Where a run may take only so long, the least a test is given, as a multiple of what it took, and none is
	// started that has less.
	leastTimeoutFactor int
}

func defaultMutateSettings() *mutateSettings {
	return &mutateSettings{batchTime: 5 * time.Second, timeoutFactor: 10, timeoutMinimum: 60 * time.Second, leastTimeoutFactor: 2}
}

// What one test does with every mutation off.
type testRun struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Skipped bool   `json:"skipped"`
	Millis  int64  `json:"millis"`
	// The mutations it comes to.
	Reached []int `json:"reached"`
}

// What became of one mutation: the first test that noticed it, or none.
type mutantResult struct {
	Id      int    `json:"id"`
	Noticed string `json:"noticed"`
	// Whether only a digest, a size or a cost noticed.
	Fingerprint bool `json:"fingerprint"`
	// Whether that test was ended by the time limit rather than failing: a slow machine can do that too.
	ByTime bool `json:"byTime,omitempty"`
	// How many tests come to it.
	Tests int `json:"tests"`
}

// A run's files, all in one directory.
type measurement struct {
	settings  *mutateSettings
	directory string
	module    string
	// The package whose tests run, relative to module: "." for smtpproof's own.
	pkg      string
	binary   string
	deadline time.Time
	workers  int
	aside    []string

	// The digests of the sources and of the tests that were measured.
	Sources string                   `json:"sources"`
	Suite   string                   `json:"suite"`
	Tests   map[string]*testRun      `json:"tests"`
	Results map[string]*mutantResult `json:"results"`
	// Per mutation not yet measured, the tests that ran and noticed nothing.
	Missed map[string][]string `json:"missed"`

	stateLock sync.Mutex
	noticed   map[string]map[string]int
}

var errOutOfTime = errors.New("out of time")

func main() {
	out := flag.String("out", "", "the directory of the measurement")
	limit := flag.Duration("for", 0, "how long to go on; 0 is to the end")
	workers := flag.Int("workers", 3, "how many test processes run at once")
	only := flag.String("only", "", "a group or a file to measure alone")
	tags := flag.String("tags", "", "build tags of the test binary")
	aside := flag.String("aside", "", "tests to leave out, separated by commas")
	pkg := flag.String("package", ".", "the package whose tests judge the mutations, relative to smtpproof/")
	rulesOnly := flag.Bool("rules", false, "write the rules and their tests from what the directory holds, and run nothing")
	flag.Parse()
	if *out == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: mutate -out <directory> [-rules] [-for <duration>] [-workers <count>] [-only <group or file>] [-aside <tests>] [-tags <tags>] [-package <dir>]")
		os.Exit(64)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if *rulesOnly {
		if err := writeRules(*out); err != nil {
			fmt.Fprintf(os.Stderr, "mutate: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := measure(ctx, *out, *limit, *workers, *only, *aside, *tags, *pkg); err != nil {
		fmt.Fprintf(os.Stderr, "mutate: %v\n", err)
		os.Exit(1)
	}
}

func measure(ctx context.Context, out string, limit time.Duration, workers int, only string, aside string, tags string, pkg string) error {
	directory, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	module, err := os.Getwd()
	if err != nil {
		return err
	}
	pkg = filepath.Clean(pkg)
	if filepath.IsAbs(pkg) || strings.HasPrefix(pkg, "..") {
		return fmt.Errorf("-package %s: not a package of the module", pkg)
	}
	if err := os.MkdirAll(filepath.Join(directory, "sources"), 0o755); err != nil {
		return err
	}
	mutants, copies, err := instrument(module, filepath.Join(directory, "sources"))
	if err != nil {
		return err
	}
	self := &measurement{
		settings: defaultMutateSettings(), directory: directory, module: module, pkg: pkg, binary: filepath.Join(directory, "mutated.test"), workers: workers,
		Tests: map[string]*testRun{}, Results: map[string]*mutantResult{}, Missed: map[string][]string{},
		noticed: map[string]map[string]int{},
		aside:   strings.FieldsFunc(aside, func(r rune) bool { return r == ',' }),
	}
	if 0 < limit {
		self.deadline = time.Now().Add(limit)
	}
	digest, suite, err := sourcesDigest(module, tags, pkg)
	if err != nil {
		return err
	}
	self.load(digest)
	if err := writeJson(filepath.Join(directory, "mutants.json"), mutants); err != nil {
		return err
	}
	if _, err := os.Stat(self.binary); err != nil || self.Sources != digest || self.Suite != suite {
		if self.Sources != digest {
			self.Tests, self.Results = map[string]*testRun{}, map[string]*mutantResult{}
		}
		self.Missed = map[string][]string{}
		for id, result := range self.Results {
			if result.Noticed == "" || result.Fingerprint {
				delete(self.Results, id)
			}
		}
		if err := self.build(ctx, copies, tags); err != nil {
			return err
		}
		self.Sources, self.Suite = digest, suite
		if err := self.save(); err != nil {
			return err
		}
	}
	for _, mutant := range mutants {
		if result := self.Results[strconv.Itoa(mutant.Id)]; result != nil && result.Noticed != "" {
			self.noticers(mutant)[result.Noticed] += 1
		}
	}
	err = self.mapTests(ctx)
	if err == nil {
		err = self.runMutants(ctx, mutants, only)
	}
	if err != nil && !errors.Is(err, errOutOfTime) {
		return err
	}
	unfinished := errors.Is(err, errOutOfTime)
	report := self.report(mutants, only, unfinished)
	if err := os.WriteFile(filepath.Join(directory, "report.md"), []byte(report), 0o644); err != nil {
		return err
	}
	fmt.Print(report)
	return nil
}

// Writes rules.md: SPEC.md's rules with their tests, and which of those ran and passed in the directory's run.
func writeRules(out string) error {
	module, err := os.Getwd()
	if err != nil {
		return err
	}
	problems, err := checkRules(module)
	if err != nil {
		return err
	}
	if 0 < len(problems) {
		return errors.New(strings.Join(problems, "\n"))
	}
	self := &measurement{module: module, Tests: map[string]*testRun{}}
	if content, err := os.ReadFile(filepath.Join(out, "results.json")); err == nil {
		if err := json.Unmarshal(content, self); err != nil {
			return err
		}
	}
	report, err := self.rulesReport()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(out, "rules.md"), []byte(report), 0o644)
}

// The digests of the sources and of the tests: smtpproof's own files, every other group's, and the judging
// package's where it is another.
func sourcesDigest(module string, tags string, pkg string) (string, string, error) {
	sources := sha256.New()
	suite := sha256.New()
	fmt.Fprintf(sources, "%s\n%s\n%s\n", tags, switchTemplate, pkg)
	names, err := filepath.Glob(filepath.Join(module, "*.go"))
	if err != nil {
		return "", "", err
	}
	if pkg != "." {
		judging, err := filepath.Glob(filepath.Join(module, pkg, "*.go"))
		if err != nil {
			return "", "", err
		}
		names = append(names, judging...)
	}
	for _, group := range mutatedGroups {
		if group.dir == "" {
			continue
		}
		files, err := group.list(module)
		if err != nil {
			return "", "", err
		}
		for _, name := range files {
			names = append(names, filepath.Join(module, group.dir, name))
		}
	}
	for _, name := range names {
		content, err := os.ReadFile(name)
		if err != nil {
			return "", "", err
		}
		hash := sources
		if strings.HasSuffix(name, "_test.go") {
			hash = suite
		}
		fmt.Fprintf(hash, "%s %d\n", filepath.Base(name), len(content))
		hash.Write(content)
	}
	return hex.EncodeToString(sources.Sum(nil)), hex.EncodeToString(suite.Sum(nil)), nil
}

func writeJson(path string, value any) error {
	content, err := json.MarshalIndent(value, "", " ")
	if err != nil {
		return err
	}
	partial := path + ".partial"
	if err := os.WriteFile(partial, content, 0o644); err != nil {
		return err
	}
	return os.Rename(partial, path)
}

func (self *measurement) load(digest string) {
	content, err := os.ReadFile(filepath.Join(self.directory, "results.json"))
	if err != nil {
		return
	}
	kept := &measurement{}
	if json.Unmarshal(content, kept) == nil && kept.Sources == digest {
		self.Sources, self.Suite, self.Tests, self.Results = kept.Sources, kept.Suite, kept.Tests, kept.Results
		if kept.Missed != nil {
			self.Missed = kept.Missed
		}
	}
}

func (self *measurement) save() error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return writeJson(filepath.Join(self.directory, "results.json"), self)
}

// The test binary over the copies. The tree keeps its sources: -overlay reads each copy in its place.
func (self *measurement) build(ctx context.Context, copies map[string]string, tags string) error {
	overlay := filepath.Join(self.directory, "overlay.json")
	if err := writeJson(overlay, map[string]any{"Replace": copies}); err != nil {
		return err
	}
	command := exec.CommandContext(ctx, "go", "test", "-c", "-overlay", overlay, "-tags", tags, "-o", self.binary, "./"+filepath.ToSlash(self.pkg))
	command.Dir = self.module
	output, err := command.CombinedOutput()
	if err != nil {
		return fmt.Errorf("the mutated sources do not build: %w\n%s", err, output)
	}
	return nil
}

func (self *measurement) late() bool {
	return !self.deadline.IsZero() && !time.Now().Before(self.deadline)
}

// Runs tests in one process of the binary, with a mutation on or none (0). Returns what the process wrote.
func (self *measurement) run(ctx context.Context, tests []string, mutantId int, reached string, timeout time.Duration) (string, error) {
	quoted := []string{}
	for _, test := range tests {
		quoted = append(quoted, regexp.QuoteMeta(test))
	}
	command := exec.CommandContext(ctx, self.binary, "-test.v", "-test.failfast", "-test.run", "^("+strings.Join(quoted, "|")+")$", "-test.timeout", timeout.String())
	command.Dir = filepath.Join(self.module, self.pkg)
	command.Env = append(os.Environ(), "SMTPPROOF_MUTANT="+strconv.Itoa(mutantId), "SMTPPROOF_REACHED="+reached)
	output, err := command.CombinedOutput()
	return string(output), err
}

// Does work for each item, workers at once, until the deadline or an error.
func forEach[T any](workers int, late func() bool, items []T, work func(item T) error) error {
	next := make(chan T)
	failures := make(chan error, workers)
	var group sync.WaitGroup
	for range workers {
		group.Add(1)
		go func() {
			defer group.Done()
			for item := range next {
				if err := work(item); err != nil {
					failures <- err
					return
				}
			}
		}()
	}
	err := func() error {
		defer close(next)
		for _, item := range items {
			if late() {
				return errOutOfTime
			}
			select {
			case next <- item:
			case err := <-failures:
				return err
			}
		}
		return nil
	}()
	group.Wait()
	select {
	case failure := <-failures:
		return failure
	default:
		return err
	}
}

// Runs every test alone with every mutation off: what it takes, and which mutations it comes to.
func (self *measurement) mapTests(ctx context.Context) error {
	command := exec.CommandContext(ctx, self.binary, "-test.list", "^(Test|Fuzz)")
	command.Dir = filepath.Join(self.module, self.pkg)
	listed, err := command.Output()
	if err != nil {
		return err
	}
	names := []string{}
	for _, name := range strings.Fields(string(listed)) {
		if self.Tests[name] == nil && !slices.Contains(self.aside, name) {
			names = append(names, name)
		}
	}
	return forEach(self.workers, self.late, names, func(name string) error {
		reached := filepath.Join(self.directory, "reached-"+name)
		os.Remove(reached)
		started := time.Now()
		output, err := self.run(ctx, []string{name}, 0, reached, 60*time.Minute)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		entry := &testRun{Name: name, Passed: err == nil, Skipped: strings.Contains(output, "--- SKIP: "+name), Millis: time.Since(started).Milliseconds()}
		if content, err := os.ReadFile(reached); err == nil {
			for _, line := range strings.Fields(string(content)) {
				if id, err := strconv.Atoi(line); err == nil {
					entry.Reached = append(entry.Reached, id)
				}
			}
			slices.Sort(entry.Reached)
		}
		os.Remove(reached)
		if !entry.Passed {
			fmt.Fprintf(os.Stderr, "mutate: %s fails with every mutation off, so it measures nothing\n%s\n", name, tail(output))
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.Tests[name] = entry
		}()
		return self.save()
	})
}

func tail(output string) string {
	lines := strings.Split(strings.TrimSpace(output), "\n")
	return strings.Join(lines[max(0, len(lines)-20):], "\n")
}

var failedTest = regexp.MustCompile(`(?m)^\s*--- FAIL: ([A-Za-z0-9_]+)`)
var runningTest = regexp.MustCompile(`(?m)^=== RUN\s+([A-Za-z0-9_]+)`)

// Runs, for each mutation not yet measured, the tests that come to it, the quickest first, until one fails.
func (self *measurement) runMutants(ctx context.Context, mutants []*mutant, only string) error {
	waiting := []*mutant{}
	for _, mutant := range mutants {
		if self.Results[strconv.Itoa(mutant.Id)] == nil && (only == "" || only == mutant.Group || only == mutant.File) {
			waiting = append(waiting, mutant)
		}
	}
	inOrder(waiting)
	left := atomic.Int64{}
	err := forEach(self.workers, self.late, waiting, func(mutant *mutant) error {
		result, err := self.measureMutant(ctx, mutant)
		if errors.Is(err, errOutOfTime) {
			// its next test doesn't fit any more, and another mutation's may
			left.Add(1)
			return nil
		}
		if err != nil {
			return err
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.Results[strconv.Itoa(mutant.Id)] = result
			delete(self.Missed, strconv.Itoa(mutant.Id))
			if result.Noticed != "" {
				self.noticers(mutant)[result.Noticed] += 1
			}
		}()
		return self.save()
	})
	if err == nil && 0 < left.Load() {
		return errOutOfTime
	}
	return err
}

// How often each test noticed a mutation of this one's function. The caller holds stateLock.
func (self *measurement) noticers(mutant *mutant) map[string]int {
	place := mutant.File + " " + mutant.Function
	if self.noticed[place] == nil {
		self.noticed[place] = map[string]int{}
	}
	return self.noticed[place]
}

// The order of a run that may be ended early: every refusal, limit and update of state at the edge, then the proof
// system, then one of each kind in each function of the circuits, then the circuits' rest, then what is left.
func inOrder(mutants []*mutant) {
	seen := map[string]bool{}
	ranks := map[int]int{}
	for _, mutant := range mutants {
		rank := 5
		switch {
		case mutant.Kind == kindPassedOn:
			// another check refused already: that one is measured by its own mutations
			rank = 6
		case mutant.Group == "edge":
			rank = 0
		case mutant.Group == "TLS parsing" || mutant.Group == "proof system":
			rank = 1
		case mutant.Group == "circuit" || mutant.Group == "part circuits" || mutant.Group == "F2 gadgets":
			first := mutant.File + " " + mutant.Function + " " + mutant.Kind
			rank = 3
			if !seen[first] {
				rank = 2
			}
			seen[first] = true
		case mutant.Group == "key set":
			rank = 4
		}
		ranks[mutant.Id] = rank
	}
	slices.SortStableFunc(mutants, func(a *mutant, b *mutant) int { return ranks[a.Id] - ranks[b.Id] })
}

// Runs the tests that come to a mutation, those that noticed others in its function first, then the quickest,
// until one fails. errOutOfTime says that the next needs more time than is left.
func (self *measurement) measureMutant(ctx context.Context, mutant *mutant) (*mutantResult, error) {
	id := strconv.Itoa(mutant.Id)
	behaviour := []*testRun{}
	fingerprints := []*testRun{}
	missed := []string{}
	noticers := map[string]int{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		missed = append(missed, self.Missed[id]...)
		for name, count := range self.noticers(mutant) {
			noticers[name] = count
		}
	}()
	for _, test := range self.Tests {
		if !test.Passed || test.Skipped || !slices.Contains(test.Reached, mutant.Id) || slices.Contains(self.aside, test.Name) {
			continue
		}
		if fingerprintTests.MatchString(test.Name) {
			fingerprints = append(fingerprints, test)
		} else {
			behaviour = append(behaviour, test)
		}
	}
	result := &mutantResult{Id: mutant.Id, Tests: len(behaviour) + len(fingerprints)}
	for i, tests := range [][]*testRun{behaviour, fingerprints} {
		tests = slices.DeleteFunc(tests, func(test *testRun) bool { return slices.Contains(missed, test.Name) })
		slices.SortFunc(tests, func(a *testRun, b *testRun) int {
			if before := noticers[b.Name] - noticers[a.Name]; before != 0 {
				return before
			}
			if a.Millis != b.Millis {
				return int(a.Millis - b.Millis)
			}
			return strings.Compare(a.Name, b.Name)
		})
		for start := 0; start < len(tests); {
			names := []string{}
			total := time.Duration(0)
			for start < len(tests) && (len(names) == 0 || total+time.Duration(tests[start].Millis)*time.Millisecond <= self.settings.batchTime) {
				names = append(names, tests[start].Name)
				total += time.Duration(tests[start].Millis) * time.Millisecond
				start += 1
			}
			timeout := max(self.settings.timeoutMinimum, time.Duration(self.settings.timeoutFactor)*total)
			if !self.deadline.IsZero() {
				left := time.Until(self.deadline)
				if left < max(self.settings.timeoutMinimum, time.Duration(self.settings.leastTimeoutFactor)*total) {
					return nil, errOutOfTime
				}
				timeout = min(timeout, left)
			}
			output, err := self.run(ctx, names, mutant.Id, "", timeout)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if err != nil {
				// the test that failed, or the one a panic or the time limit ended
				if found := failedTest.FindStringSubmatch(output); found != nil {
					result.Noticed = found[1]
				} else if running := runningTest.FindAllStringSubmatch(output, -1); 0 < len(running) {
					result.Noticed = running[len(running)-1][1]
				} else {
					result.Noticed = names[0]
				}
				result.Fingerprint = i == 1
				result.ByTime = strings.Contains(output, "panic: test timed out after")
				return result, nil
			}
			missed = append(missed, names...)
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.Missed[id] = slices.Clone(missed)
			}()
			if err := self.save(); err != nil {
				return nil, err
			}
		}
	}
	return result, nil
}

// The table of what was noticed, then every mutation no behaviour test noticed.
func (self *measurement) report(mutants []*mutant, only string, unfinished bool) string {
	var out strings.Builder
	passed, skipped, failed := 0, 0, 0
	for _, test := range self.Tests {
		switch {
		case test.Skipped:
			skipped += 1
		case test.Passed:
			passed += 1
		default:
			failed += 1
		}
	}
	fmt.Fprintf(&out, "# What the tests notice\n\nWritten by `smtpproof/mutate`. With every mutation off: %d tests pass, %d are skipped, %d fail.\n", passed, skipped, failed)
	if unfinished {
		out.WriteString("\nNot finished: the time given ended first. The same command goes on from here.\n")
	}
	if 0 < len(self.aside) {
		fmt.Fprintf(&out, "\nLeft out, since each takes longer than one run may: %s. What only they would notice stands below as not noticed.\n", strings.Join(self.aside, ", "))
	}
	out.WriteString("\n| Part | Taken away | Mutations | Noticed | By a digest or size alone | Not noticed | No test comes there | Not measured |\n|---|---|---|---|---|---|---|---|\n")
	kinds := []string{kindAssert, kindWire, kindTerm, kindConstant, kindPublic, kindRefusal, kindPassedOn, kindAlternative, kindBound, kindState, kindTranscript, kindCall}
	total := make([]int, 6)
	row := func(name string, kind string, counts []int) {
		fmt.Fprintf(&out, "| %s | %s | %d | %d | %d | %d | %d | %d |\n", name, kind, counts[0], counts[1], counts[2], counts[3], counts[4], counts[5])
	}
	missed := []*mutant{}
	for _, group := range mutatedGroups {
		for _, kind := range kinds {
			counts := make([]int, 6)
			for _, mutant := range mutants {
				if mutant.Group != group.name || mutant.Kind != kind || (only != "" && only != mutant.Group && only != mutant.File) {
					continue
				}
				result := self.Results[strconv.Itoa(mutant.Id)]
				if result != nil && result.Tests == 0 && (kind == kindWire || kind == kindTerm) {
					// the value is no wire, or no circuit has it: there is nothing to take away
					continue
				}
				counts[0] += 1
				switch {
				case result == nil:
					counts[5] += 1
				case result.Tests == 0:
					counts[4] += 1
					missed = append(missed, mutant)
				case result.Noticed == "":
					counts[3] += 1
					missed = append(missed, mutant)
				case result.Fingerprint:
					counts[2] += 1
					missed = append(missed, mutant)
				default:
					counts[1] += 1
				}
			}
			if 0 < counts[0] {
				row(group.name, kind, counts)
				for i, count := range counts {
					total[i] += count
				}
			}
		}
	}
	row("All", "", total)
	out.WriteString("\nWhat no test of behaviour noticed:\n\n| Id | Part | Taken away | Where | Text | Tests that come there | Noticed by |\n|---|---|---|---|---|---|---|\n")
	for _, mutant := range missed {
		result := self.Results[strconv.Itoa(mutant.Id)]
		noticed := "none"
		if result.Noticed != "" {
			noticed = result.Noticed
		}
		fmt.Fprintf(&out, "| %d | %s | %s | `%s:%d` %s | `%s` | %d | %s |\n", mutant.Id, mutant.Group, mutant.Kind, mutant.File, mutant.Line, mutant.Function, strings.ReplaceAll(mutant.Text, "|", "\\|"), result.Tests, noticed)
	}
	byTime := []string{}
	for _, mutant := range mutants {
		if result := self.Results[strconv.Itoa(mutant.Id)]; result != nil && result.ByTime {
			byTime = append(byTime, fmt.Sprintf("%d (%s)", mutant.Id, result.Noticed))
		}
	}
	if 0 < len(byTime) {
		fmt.Fprintf(&out, "\nCounted as noticed because the test ran out of time, which a slow machine can cause too: %s.\n", strings.Join(byTime, ", "))
	}
	return out.String()
}

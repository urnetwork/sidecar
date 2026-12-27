//go:build sidecar_check

// D-TEST-3's budget rule (TEST-M1-09): "22.5's gates and 22.9's budgets fail the build; raising one needs
// a reviewed change". testdata/budgets.yml is the ledger, and this rule holds it two ways:
//
//   - a limit raised above the sidecar branch's, removed, or a row dropped is a finding unless the same
//     change rewrites the row's reviewed line, as sdk/build/APPLE_EXTENSION_MEMORY_BUDGET.md records each
//     raise of its own ceilings; a cut needs nothing;
//   - each bench row of this module whose benchmark has landed runs here for its allocations and bytes,
//     which hold on any machine, so a regression fails make check; its time waits for a quiet T5 host.
//
// The size rows hold the numbers make size enforces, read from this package's settings, so the two never
// part. This package imports only sidecartest's own tables (TestNoQuotedFirstPartyPathHere), so it reads the
// ledger's few fields it needs itself; sidecartest.ParseBudgets is the strict reader, and
// sidecartest.CheckBudget the full one, which T5 runs.

package check

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// What this rule reads of a row.
type budgetRow struct {
	Id       string             `yaml:"id"`
	Spec     string             `yaml:"spec"`
	Kind     string             `yaml:"kind"`
	Owner    string             `yaml:"owner"`
	Module   string             `yaml:"module"`
	Package  string             `yaml:"package"`
	Name     string             `yaml:"name"`
	Limits   map[string]float64 `yaml:"limits"`
	Reviewed string             `yaml:"reviewed"`
}

type budgetLedger struct {
	Budgets []*budgetRow `yaml:"budgets"`
}

func (self *budgetLedger) row(id string) *budgetRow {
	for _, row := range self.Budgets {
		if row.Id == id {
			return row
		}
	}
	return nil
}

func parseBudgetLedger(data []byte) (*budgetLedger, error) {
	ledger := &budgetLedger{}
	if err := yaml.Unmarshal(data, ledger); err != nil {
		return nil, fmt.Errorf("budgets: %w", err)
	}
	return ledger, nil
}

// The ledger, from the checkout's testdata.
func (self *repository) budgets(t testing.TB) *budgetLedger {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(self.moduleDirectory, "testdata", "budgets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	ledger, err := parseBudgetLedger(data)
	if err != nil {
		t.Fatal(err)
	}
	return ledger
}

// What head loosens against base without review: a limit raised or removed, or a row dropped, where the
// row's reviewed line did not change with it.
func budgetRaiseFindings(base *budgetLedger, head *budgetLedger) []string {
	findings := []string{}
	for _, baseRow := range base.Budgets {
		headRow := head.row(baseRow.Id)
		if headRow == nil {
			findings = append(findings, findingf("budget %s was dropped, which drops its gate: keep the row and raise it with a reviewed line (D-TEST-3)", baseRow.Id))
			continue
		}
		if headRow.Reviewed != "" && headRow.Reviewed != baseRow.Reviewed {
			continue
		}
		for _, name := range slices.Sorted(maps.Keys(baseRow.Limits)) {
			headValue, kept := headRow.Limits[name]
			switch {
			case !kept:
				findings = append(findings, findingf("budget %s's %s limit was removed with no new reviewed line (D-TEST-3)", baseRow.Id, name))
			case baseRow.Limits[name] < headValue:
				findings = append(findings, findingf("budget %s's %s rose from %v to %v with no new reviewed line (D-TEST-3)", baseRow.Id, name, baseRow.Limits[name], headValue))
			}
		}
	}
	return findings
}

// The ledger as the sidecar branch holds it at this checkout's merge base, or nil with why there is none
// to compare: no sidecar branch, as on a release tree, or no ledger there yet.
func (self *repository) baseBudgets() (*budgetLedger, string, error) {
	git := func(arguments ...string) (string, error) {
		command := exec.Command("git", arguments...)
		command.Dir = self.moduleDirectory
		command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		output, err := command.Output()
		if err != nil {
			var exitError *exec.ExitError
			if errors.As(err, &exitError) {
				return "", fmt.Errorf("git %s: %w %s", strings.Join(arguments, " "), err, strings.TrimSpace(string(exitError.Stderr)))
			}
			return "", err
		}
		return strings.TrimSpace(string(output)), nil
	}
	if _, err := git("rev-parse", "--verify", "--quiet", "refs/heads/sidecar"); err != nil {
		return nil, "no sidecar branch in this clone", nil
	}
	base, err := git("merge-base", "HEAD", "sidecar")
	if err != nil {
		return nil, "", err
	}
	prefix, err := git("rev-parse", "--show-prefix")
	if err != nil {
		return nil, "", err
	}
	data, err := git("show", base+":"+prefix+"testdata/budgets.yml")
	if err != nil {
		return nil, "the sidecar branch has no ledger at " + base, nil
	}
	ledger, err := parseBudgetLedger([]byte(data))
	if err != nil {
		return nil, "", fmt.Errorf("the ledger at %s: %w", base, err)
	}
	return ledger, "", nil
}

// This checkout raises no budget without its reviewed line.
func TestBudgetsRiseOnlyWithAReviewedLine(t *testing.T) {
	repository := openThisCheckout(t)
	head := repository.budgets(t)
	base, why, err := repository.baseBudgets()
	if err != nil {
		t.Fatal(err)
	}
	if base == nil {
		repository.report("budgets: nothing to compare the ledger with (%s), so no raise is checked here", why)
		return
	}
	for _, finding := range budgetRaiseFindings(base, head) {
		t.Error(finding)
	}
}

// A raise with no new reviewed line fails, and so do a removed limit and a dropped row; a raise whose
// reviewed line changed, a cut and a new row do not.
func TestBudgetsFailOnARaiseWithNoReviewedLine(t *testing.T) {
	parse := func(text string) *budgetLedger {
		t.Helper()
		ledger, err := parseBudgetLedger([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return ledger
	}
	base := parse(`budgets:
  - {id: gate, kind: bench, limits: {ns_per_op: 1000, allocs_per_op: 0}, reviewed: ""}
  - {id: find, kind: path, limits: {postgres: 0, redis_calls: 1}, reviewed: "kept"}
  - {id: size, kind: size, limits: {bytes: 1048576}}
`)
	raised := parse(`budgets:
  - {id: gate, kind: bench, limits: {ns_per_op: 1200, allocs_per_op: 0}, reviewed: ""}
  - {id: find, kind: path, limits: {postgres: 0}, reviewed: "kept"}
`)
	wantFindings(t, budgetRaiseFindings(base, raised),
		"budget gate's ns_per_op rose from 1000 to 1200 with no new reviewed line (D-TEST-3)",
		"budget find's redis_calls limit was removed with no new reviewed line (D-TEST-3)",
		"budget size was dropped, which drops its gate: keep the row and raise it with a reviewed line (D-TEST-3)",
	)
	reviewed := parse(`budgets:
  - {id: gate, kind: bench, limits: {ns_per_op: 1200, allocs_per_op: 0}, reviewed: "2026-11-09: a reviewer, for a reason"}
  - {id: find, kind: path, limits: {postgres: 0, redis_calls: 0}, reviewed: "kept"}
  - {id: size, kind: size, limits: {bytes: 1048576}}
  - {id: new, kind: size, limits: {bytes: 1}}
`)
	wantFindings(t, budgetRaiseFindings(base, reviewed))
}

// The size rows hold what make size enforces.
func TestBudgetSizeRowsHoldTheSizeGatesNumbers(t *testing.T) {
	repository := openThisCheckout(t)
	ledger := repository.budgets(t)
	settings := defaultCheckSettings()
	for id, want := range map[string]int64{
		"ios-extension-device-role": settings.iosExtensionAddedMaxByteCount,
		"page-worker-wasm":          settings.sidecarHttpGoalByteCount,
	} {
		row := ledger.row(id)
		if row == nil || row.Limits["bytes"] != float64(want) {
			t.Errorf("budget %s does not hold make size's %d B", id, want)
		}
	}
}

// One benchmark's line of a go test -bench -benchmem run: name, -N suffix, iterations, then value-unit
// pairs.
var budgetBenchLinePattern = regexp.MustCompile(`^(Benchmark[^\s]*?)(-[0-9]+)?\s+[0-9]+\s+(.*)$`)

// One benchmark of a run: its package's import path, from the run's pkg: line, and its name.
type budgetBench struct {
	packagePath string
	name        string
}

// Each benchmark's allocs/op and B/op in a run's output, the worst of any repeats.
func budgetBenchAllocations(output []byte) (map[budgetBench]map[string]float64, error) {
	results := map[budgetBench]map[string]float64{}
	packagePath := ""
	for _, line := range strings.Split(string(output), "\n") {
		if after, found := strings.CutPrefix(line, "pkg: "); found {
			packagePath = strings.TrimSpace(after)
			continue
		}
		match := budgetBenchLinePattern.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			continue
		}
		if packagePath == "" {
			return nil, fmt.Errorf("%q: no pkg: line above it says whose benchmark it is", line)
		}
		fields := strings.Fields(match[3])
		values := map[string]float64{}
		for index := 0; index+1 < len(fields); index += 2 {
			value, err := strconv.ParseFloat(fields[index], 64)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", line, err)
			}
			switch fields[index+1] {
			case "allocs/op":
				values["allocs_per_op"] = value
			case "B/op":
				values["bytes_per_op"] = value
			}
		}
		if len(values) != 2 {
			return nil, fmt.Errorf("%q: no allocs/op and B/op, so the run was not -benchmem", line)
		}
		bench := budgetBench{packagePath: packagePath, name: match[1]}
		if results[bench] == nil {
			results[bench] = values
			continue
		}
		for name, value := range values {
			results[bench][name] = max(results[bench][name], value)
		}
	}
	return results, nil
}

// A run of several packages gives each benchmark to the package that ran it, the worst of its repeats, so one package's
// benchmark never passes for another's of the same name; a line with no allocations, or of no package, is refused.
func TestBudgetBenchmarksAreReadByPackage(t *testing.T) {
	results, err := budgetBenchAllocations([]byte("goos: darwin\npkg: example.test/budgets\ncpu: a processor\n" +
		"BenchmarkGate-2 \t 100\t 12.5 ns/op\t 0 B/op\t 0 allocs/op\nBenchmarkGate-2 \t 100\t 11.5 ns/op\t 16 B/op\t 1 allocs/op\nPASS\nok  \texample.test/budgets\t0.1s\n" +
		"goos: darwin\npkg: example.test/budgets/device\nBenchmarkGate \t 100\t 9 ns/op\t 48 B/op\t 3 allocs/op\nPASS\nok  \texample.test/budgets/device\t0.1s\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := map[budgetBench]map[string]float64{
		{packagePath: "example.test/budgets", name: "BenchmarkGate"}:        {"bytes_per_op": 16, "allocs_per_op": 1},
		{packagePath: "example.test/budgets/device", name: "BenchmarkGate"}: {"bytes_per_op": 48, "allocs_per_op": 3},
	}
	if !maps.EqualFunc(results, want, maps.Equal[map[string]float64, map[string]float64]) {
		t.Errorf("the run was read as %v, not %v", results, want)
	}
	for _, refused := range []string{
		"pkg: example.test/budgets\nBenchmarkGate-2 100 12.5 ns/op\n",
		"BenchmarkGate-2 100 12.5 ns/op 0 B/op 0 allocs/op\n",
	} {
		if results, err := budgetBenchAllocations([]byte(refused)); err == nil {
			t.Errorf("%q was read as %v", refused, results)
		}
	}
}

// Each bench row of this module whose benchmark has landed holds its allocations and bytes at every make
// check, over 100 iterations; time is t5's. A row whose benchmark has not landed is reported missing.
//
// One go command runs every package's benchmarks: it builds the packages side by side, as far as the caller's
// compile gate lets it, and then runs them one after the other, as go test does whenever -bench is given. The builds
// are the root package's, once with its tests and once for the packages above it, and take most of this test's time,
// more than go test's own 10 minutes on a busy machine: run it under make check's TEST_TIMEOUT.
func TestBudgetBenchmarksHoldTheirAllocations(t *testing.T) {
	repository := openThisCheckout(t)
	ledger := repository.budgets(t)
	packageRows := map[string][]*budgetRow{}
	names := []string{}
	for _, row := range ledger.Budgets {
		if row.Kind == "bench" && row.Module == "sidecar" {
			packageRows[row.Package] = append(packageRows[row.Package], row)
			names = append(names, row.Name)
		}
	}
	arguments := []string{"test", "-run", "^$", "-bench", "^(" + strings.Join(names, "|") + ")$", "-benchtime", "100x", "-benchmem", "-count", "1"}
	packageNames := slices.Sorted(maps.Keys(packageRows))
	for _, packageName := range packageNames {
		arguments = append(arguments, "./"+packageName)
	}
	output, err := runGo(repository.moduleDirectory, goEnvironment(), arguments...)
	if err != nil {
		t.Fatal(err)
	}
	results, err := budgetBenchAllocations(output)
	if err != nil {
		t.Fatal(err)
	}
	held := 0
	for _, packageName := range packageNames {
		for _, row := range packageRows[packageName] {
			result, ran := results[budgetBench{packagePath: path.Join(repository.modulePath, packageName), name: row.Name}]
			if !ran {
				repository.report("budgets: missing, which is never a pass: %s's %s did not run in %s (%s)", row.Id, row.Name, packageName, row.Owner)
				continue
			}
			_, allocsSet := row.Limits["allocs_per_op"]
			_, bytesSet := row.Limits["bytes_per_op"]
			if !allocsSet && !bytesSet {
				repository.report("budgets: missing, which is never a pass: %s's %s ran and %s has set no allocation limit", row.Id, row.Name, row.Owner)
				continue
			}
			rowHeld := true
			for _, name := range []string{"allocs_per_op", "bytes_per_op"} {
				if limit, set := row.Limits[name]; set && limit < result[name] {
					t.Errorf("budget %s: %s's %s is %v, over its %v (%s)", row.Id, row.Name, name, result[name], limit, row.Spec)
					rowHeld = false
				}
			}
			if rowHeld {
				held += 1
			}
		}
	}
	if held == 0 {
		t.Error("no budget held: the ledger's benchmarks did not run")
	}
}

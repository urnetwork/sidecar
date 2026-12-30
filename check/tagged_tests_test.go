//go:build sidecar_check

// Every test file is one that something runs. go test ./... leaves out a file behind a build tag of its own without a word,
// so a group of tests can fail, or stop building, for months with every script green. A file is accounted for where test.sh's
// go test ./... has it on the Mac, with the test hooks or without, where a leg of the every-leg runner has it, which builds
// without them (sidecartest/legs), where local/tagged.sh has its build, or where local/tagged.sh names what else runs it.
// That script holds the only list there is, so this reads it from there. The page's build has no leg for the root's tests:
// TestPageWorkerServices (page_services_leg_test.go) runs those that only it has, without a list.

package check

import (
	"go/build"
	"go/build/constraint"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// One build that a test file can be part of, and what runs it.
type taggedTestBuild struct {
	// the module it is of, "" for any
	module string
	// the package it is of, with its module in front, "" for any
	packageName string
	goos        string
	goarch      string
	cgoEnabled  bool
	tags        []string
	runner      string
}

// Whether the go command puts the file, which is of that module, in this build.
func (self *taggedTestBuild) has(t testing.TB, module string, file *sourceFile) bool {
	t.Helper()
	if self.packageName != "" && self.packageName != file.packageName {
		return false
	}
	if self.module != "" && self.module != module {
		return false
	}
	buildContext := build.Default
	buildContext.GOOS, buildContext.GOARCH = self.goos, self.goarch
	buildContext.CgoEnabled = self.cgoEnabled
	buildContext.BuildTags = self.tags
	// the race detector's own files too: test.sh runs every module under it
	buildContext.ToolTags = append(slices.Clone(build.Default.ToolTags), "race")
	matched, err := buildContext.MatchFile(filepath.Dir(file.path), filepath.Base(file.path))
	if err != nil {
		t.Fatal(err)
	}
	if !matched {
		buildContext.ToolTags = build.Default.ToolTags
		if matched, err = buildContext.MatchFile(filepath.Dir(file.path), filepath.Base(file.path)); err != nil {
			t.Fatal(err)
		}
	}
	return matched
}

// A tag, or a test file, whose tests something else than local/tagged.sh runs, in the packages it names.
type taggedTestElsewhere struct {
	name         string
	packageNames []string
	runner       string
}

// What local/tagged.sh runs, and what it says that something else does.
func readTaggedTestScript(t testing.TB, repository *repository) ([]*taggedTestBuild, []*taggedTestElsewhere) {
	t.Helper()
	output, err := exec.CommandContext(t.Context(), "bash", filepath.Join(repository.moduleDirectory, "local", "tagged.sh"), "--list").Output()
	if err != nil {
		t.Fatal(err)
	}
	builds, elsewhere := []*taggedTestBuild{}, []*taggedTestElsewhere{}
	for _, line := range strings.Split(strings.TrimSpace(string(output)), "\n") {
		kind, row, _ := strings.Cut(line, "|")
		columns := strings.Split(row, "|")
		switch {
		case kind == "elsewhere" && len(columns) == 3 && columns[2] != "":
			elsewhere = append(elsewhere, &taggedTestElsewhere{name: columns[0], packageNames: strings.Fields(columns[1]), runner: columns[2]})
		case kind == "build" && len(columns) == 4 && (columns[3] == "host" || columns[3] == "linux"):
			// the host is the Mac that test.sh runs on, so a file for Linux alone needs a row for Linux
			goos := "darwin"
			if columns[3] == "linux" {
				goos = "linux"
			}
			builds = append(builds, &taggedTestBuild{
				packageName: filepath.ToSlash(filepath.Join(columns[0], columns[1])),
				goos:        goos,
				goarch:      "arm64",
				tags:        strings.Split(columns[2], ","),
				runner:      "local/tagged.sh's " + row,
			})
		default:
			t.Fatalf("local/tagged.sh --list says %q", line)
		}
	}
	return builds, elsewhere
}

// What test.sh runs of every module on the Mac, with the test hooks and without, the builds of the every-leg runner's table,
// each of its module, and the page's, whose own tests of these two packages TestPageWorkerServices runs. A leg that its row
// says no runner here has counts too: the table says why.
func legTestBuilds(t testing.TB, repository *repository) []*taggedTestBuild {
	t.Helper()
	rows, err := legRunnerRows(nil, filepath.Join(repository.moduleDirectory, filepath.FromSlash(legRunnerTablePath)))
	if err != nil {
		t.Fatal(err)
	}
	builds := []*taggedTestBuild{}
	for _, row := range rows {
		builds = append(builds, &taggedTestBuild{
			module:     row.module,
			goos:       row.goos,
			goarch:     row.goarch,
			cgoEnabled: row.cgo,
			tags:       row.tags,
			runner:     "the leg " + row.name,
		})
	}
	for _, hooks := range [][]string{nil, {sidecarTestHooksTag}} {
		for _, cgoEnabled := range []bool{false, true} {
			builds = append(builds, &taggedTestBuild{
				goos:       "darwin",
				goarch:     "arm64",
				cgoEnabled: cgoEnabled,
				tags:       hooks,
				runner:     "test.sh",
			})
		}
		for _, packageName := range []string{".", "sidecartest/computetest"} {
			builds = append(builds, &taggedTestBuild{
				packageName: packageName,
				goos:        "js",
				goarch:      "wasm",
				tags:        append([]string{sidecarPageTag}, hooks...),
				runner:      "TestPageWorkerServices",
			})
		}
	}
	return builds
}

// The tags that a file's constraint asks for: those that turn it on where nothing else changes.
func neededTags(expression constraint.Expr) []string {
	tags := []string{}
	var walk func(expression constraint.Expr)
	walk = func(expression constraint.Expr) {
		switch value := expression.(type) {
		case *constraint.TagExpr:
			tags = append(tags, value.Tag)
		case *constraint.AndExpr:
			walk(value.X)
			walk(value.Y)
		case *constraint.OrExpr:
			walk(value.X)
			walk(value.Y)
		}
	}
	walk(expression)
	return tags
}

// The test files that nothing runs, and the rows of local/tagged.sh that no file needs.
func taggedTestFindings(t testing.TB, repository *repository, legBuilds []*taggedTestBuild) []string {
	t.Helper()
	builds, elsewhere := readTaggedTestScript(t, repository)
	findings, used := []string{}, map[string]bool{}
	for _, file := range repository.sourceFiles(t) {
		// a nested module's packages have its name in front
		module, _, _ := strings.Cut(file.packageName, "/")
		if repository.module(t, module) == nil {
			module = "."
		}
		if !file.isTest || slices.ContainsFunc(legBuilds, func(each *taggedTestBuild) bool { return each.has(t, module, file) }) {
			continue
		}
		found := false
		for _, each := range builds {
			if each.has(t, module, file) {
				found, used[each.runner] = true, true
			}
		}
		tags := neededTags(file.constraint)
		for _, each := range elsewhere {
			named := slices.Contains(tags, each.name) || each.name == filepath.Base(file.path)
			if named && slices.Contains(each.packageNames, file.packageName) {
				found, used[each.name] = true, true
			}
		}
		if !found {
			findings = append(findings, repository.displayPath(file.path)+": no leg has this test file, and local/tagged.sh has neither its build nor what else runs it, so nothing runs its tests")
		}
	}
	for _, each := range builds {
		if !used[each.runner] {
			findings = append(findings, each.runner+": no test file needs this build")
		}
	}
	for _, each := range elsewhere {
		if !used[each.name] {
			findings = append(findings, "local/tagged.sh's "+each.name+", which "+each.runner+" runs: no test file needs this row")
		}
	}
	slices.Sort(findings)
	return findings
}

func TestEveryTestFileHasARunner(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	failFindings(t, "tagged tests", taggedTestFindings(t, repository, legTestBuilds(t, repository)))
}

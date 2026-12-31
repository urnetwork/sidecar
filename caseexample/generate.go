package caseexample

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const (
	areasName   = "areas.json"
	waitsName   = "waits.json"
	withoutName = "without.json"
	introName   = "intro.md"
	runSuffix   = ".run.json"
)

// The keys of values, in no order.
func mapKeys[V any](values map[string]V) iter.Seq[string] {
	return maps.Keys(values)
}

// Keeps a folder of examples: what a person wrote about each case is in .cases, and everything else is made here.
type Generator struct {
	// The examples' folder.
	Folder string
	Rules  *Rules
	// Every case there is, with its test. Nil holds the examples to no list.
	Tests map[string]string
	// A round's records and results, whose green runs the examples are to show. With no results the runs stay as they are.
	Records []*Record
	Results Results
}

// What the generator found, and would write.
type Made struct {
	// The files by their path in the folder, with slashes.
	Files map[string]string
	// The files that belong to no example, or to a run that is no longer green.
	Stale []string
	// The cases whose run is shown, and those that have none yet.
	Recorded, Unrecorded []string
	// What the author may want to add, which keeps nothing from being right.
	Notes []string
	// What keeps an example from being right. The other examples are made all the same.
	Problems []error
}

// Notes what keeps an example from being right.
func (self *Made) problem(format string, args ...any) {
	self.Problems = append(self.Problems, fmt.Errorf(format, args...))
}

// Reads the folder and says what should be in it. The error is one that keeps all of it from being made.
func (self *Generator) Make() (*Made, error) {
	made := &Made{Files: map[string]string{}}
	areas, examples, err := self.read(made)
	if err != nil {
		return nil, err
	}
	intro, err := os.ReadFile(filepath.Join(self.Folder, CasesFolder, introName))
	if err != nil {
		return nil, err
	}
	waits, err := self.readWaits(made, examples)
	if err != nil {
		return nil, err
	}
	kept := map[string]bool{}
	for _, example := range examples {
		run, problems := self.runOf(example)
		files := map[string]string{}
		if len(problems) == 0 {
			files, err = Render(example, run, waits[example.Case], self.Rules)
			if err != nil {
				problems = append(problems, err)
			}
		}
		if run != nil && len(problems) == 0 {
			encoded, err := encodeCaseFile(run)
			if err != nil {
				return nil, err
			}
			// all of it is published, what the page leaves out too
			for _, err := range self.Rules.refuse("the run", run.text()) {
				problems = append(problems, fmt.Errorf("%s: %w", example.Case, err))
			}
			files["../../"+CasesFolder+"/"+example.Case+runSuffix] = encoded
		}
		if 0 < len(problems) {
			made.Problems = append(made.Problems, problems...)
			// what was there stays until the example is right again
			kept[example.Folder] = true
			kept[CasesFolder+"/"+example.Case+runSuffix] = true
			run, _ = ReadRun(self.Folder, example.Case)
		} else {
			for name, text := range files {
				made.Files[filepath.ToSlash(filepath.Join(example.Folder, name))] = text
			}
		}
		if run != nil {
			if 0 < len(run.Commands) && !slices.ContainsFunc(example.Steps, func(step *ExampleStep) bool { return 0 < len(step.Types) }) {
				made.Notes = append(made.Notes, fmt.Sprintf("%s: no step shows a command, and its run types %d, such as %q", example.Case, len(run.Commands), run.Commands[0]))
			}
			made.Recorded = append(made.Recorded, example.Case)
		} else {
			made.Unrecorded = append(made.Unrecorded, example.Case)
		}
	}
	index, err := RenderIndex(string(intro), areas, examples, waits, func(example *Example) bool { return slices.Contains(made.Recorded, example.Case) }, self.Rules)
	if err != nil {
		made.Problems = append(made.Problems, err)
	} else {
		made.Files[readmeName] = index
	}
	return made, self.findStale(made, kept)
}

// One thing that examples wait for until it is open: a seller, or another company's yes.
type Wait struct {
	Name string `json:"name"`
	// What a page says while it isn't open, in one sentence: "Works once a seller of models is open."
	Says string `json:"says"`
	Open bool   `json:"open"`
}

var waitsForm = atFirstUse(`^Works (?:in full )?once [^\n]*[^.\n]\.$`)

// Says for each case, by its id, the sentences on what it still waits for.
func (self *Generator) readWaits(made *Made, examples []*Example) (map[string][]string, error) {
	waits, known := []*Wait{}, map[string]*Wait{}
	if _, err := readCaseFile(filepath.Join(self.Folder, CasesFolder, waitsName), &waits); err != nil {
		return nil, err
	}
	for _, wait := range waits {
		if known[wait.Name] = wait; !waitsForm().MatchString(wait.Says) {
			made.problem("%s: %s: one sentence that starts with \"Works once\" and ends in a full stop: %q", waitsName, wait.Name, wait.Says)
		}
	}
	says := map[string][]string{}
	for _, example := range examples {
		for _, name := range example.Waits {
			if wait := known[name]; wait == nil {
				made.problem("%s: waits: %s has no %q", example.Case, waitsName, name)
			} else if !wait.Open {
				says[example.Case] = append(says[example.Case], wait.Says)
			}
		}
	}
	return says, nil
}

// Reads the areas and every example, and holds them to each other and to the list of cases.
func (self *Generator) read(made *Made) ([]*Area, []*Example, error) {
	cases := filepath.Join(self.Folder, CasesFolder)
	areas := []*Area{}
	if found, err := readCaseFile(filepath.Join(cases, areasName), &areas); err != nil {
		return nil, nil, err
	} else if !found {
		return nil, nil, fmt.Errorf("%s has no %s", cases, areasName)
	}
	entries, err := os.ReadDir(cases)
	if err != nil {
		return nil, nil, err
	}
	examples, folders := []*Example{}, map[string]string{}
	wrong := map[string]bool{}
	for _, entry := range entries {
		caseId, isCase := strings.CutSuffix(entry.Name(), ".json")
		if !isCase || strings.HasSuffix(entry.Name(), runSuffix) || slices.Contains([]string{areasName, waitsName, withoutName}, entry.Name()) {
			continue
		}
		if !caseIdPattern().MatchString(caseId) {
			made.problem("%s/%s is named for no case", CasesFolder, entry.Name())
			continue
		}
		example, err := ReadExample(self.Folder, caseId)
		if err != nil {
			made.Problems = append(made.Problems, err)
			wrong[caseId] = true
			continue
		}
		area, _, _ := strings.Cut(example.Folder, "/")
		if !slices.ContainsFunc(areas, func(each *Area) bool { return each.Folder == area }) {
			made.problem("%s: folder: %s has no area %q", caseId, areasName, area)
		}
		if other := folders[example.Folder]; other != "" {
			made.problem("%s: folder: %s stands there already", caseId, other)
			continue
		}
		folders[example.Folder] = caseId
		if test, known := self.Tests[caseId]; self.Tests != nil && !known {
			made.problem("%s: there is no such case", caseId)
		} else if self.Tests != nil && !isTestOf(example.Test, test) {
			made.problem("%s: test: %s is no test of this case, whose own is %s", caseId, example.Test, test)
		}
		examples = append(examples, example)
	}
	return areas, examples, self.holdToCases(made, examples, wrong)
}

// Cases that no person could follow, and why they have no example.
type Without struct {
	Why   string   `json:"why"`
	Cases []string `json:"cases"`
}

// Every case has an example or stands in without.json, and none has both. wrong are the cases whose example can't be read.
func (self *Generator) holdToCases(made *Made, examples []*Example, wrong map[string]bool) error {
	withouts, listed := []*Without{}, map[string]bool{}
	if _, err := readCaseFile(filepath.Join(self.Folder, CasesFolder, withoutName), &withouts); err != nil {
		return err
	}
	if self.Tests == nil {
		return nil
	}
	hasExample := func(caseId string) bool {
		return wrong[caseId] || slices.ContainsFunc(examples, func(example *Example) bool { return example.Case == caseId })
	}
	for _, without := range withouts {
		for _, caseId := range without.Cases {
			listed[caseId] = true
			if _, known := self.Tests[caseId]; !known {
				made.problem("%s: %s: there is no such case", withoutName, caseId)
			} else if hasExample(caseId) {
				made.problem("%s: %s has an example", withoutName, caseId)
			}
		}
	}
	for _, caseId := range slices.Sorted(mapKeys(self.Tests)) {
		if !listed[caseId] && !hasExample(caseId) {
			made.problem("%s: has no example", caseId)
		}
	}
	return nil
}

// Whether test is caseTest or one of its variants: TestE2eUserMail1Reply is of TestE2eUserMail1, TestE2eUserMail10 isn't.
func isTestOf(test string, caseTest string) bool {
	variant, found := strings.CutPrefix(test, caseTest)
	return found && (variant == "" || !('0' <= variant[0] && variant[0] <= '9'))
}

// The run that the example shows: the round's, where the round ran its test to a green end, and the one that is kept
// where the round didn't run it. A test that wasn't green shows none.
func (self *Generator) runOf(example *Example) (*Run, []error) {
	problem := func(format string, args ...any) []error {
		return []error{fmt.Errorf(example.Case+": "+format, args...)}
	}
	if !self.Results.Ran(example.Test) {
		run, err := ReadRun(self.Folder, example.Case)
		if err != nil {
			return nil, problem("%w", err)
		}
		return run, nil
	}
	if !self.Results.Green(example.Test) {
		return nil, nil
	}
	record, err := example.recordOf(self.Records)
	if err != nil {
		return nil, problem("%w", err)
	}
	if !record.Passed {
		return nil, nil
	}
	run, missing := example.RunOf(record)
	if len(missing) == 0 {
		return run, nil
	}
	problems := []error{}
	for _, each := range missing {
		problems = append(problems, problem("%s", each)...)
	}
	screens := []string{}
	for _, step := range record.Steps {
		if each := fmt.Sprintf("%s: %s", step.Device, step.What); step.Kind == StepShown && !slices.Contains(screens, each) {
			screens = append(screens, each)
		}
	}
	return nil, append(problems, problem("what the case types:\n\t%s\nand shows:\n\t%s", strings.Join(run.Commands, "\n\t"), strings.Join(screens, "\n\t"))...)
}

// Finds the files that nothing makes any longer, and says which files aren't the generator's at all.
func (self *Generator) findStale(made *Made, kept map[string]bool) error {
	return filepath.WalkDir(self.Folder, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		inside, err := filepath.Rel(self.Folder, path)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(inside)
		folder, base := name[:max(0, strings.LastIndex(name, "/"))], entry.Name()
		if _, isMade := made.Files[name]; isMade || kept[name] || kept[folder] || name == readmeName {
			return nil
		}
		switch {
		case folder == CasesFolder && strings.HasSuffix(base, runSuffix), folderPattern().MatchString(folder) && (base == readmeName || base == scriptName):
			made.Stale = append(made.Stale, name)
		case folder != CasesFolder:
			made.problem("%s: no example makes this file", name)
		}
		return nil
	})
}

// Puts the files into the folder, and takes out what is stale. It returns how many files changed.
func (self *Generator) Write(made *Made) (int, error) {
	changed := 0
	for _, name := range slices.Sorted(mapKeys(made.Files)) {
		path, mode := filepath.Join(self.Folder, filepath.FromSlash(name)), fs.FileMode(0o644)
		if filepath.Base(path) == scriptName {
			mode = 0o755
		}
		if before, err := os.ReadFile(path); err == nil && string(before) == made.Files[name] {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return changed, err
		}
		if err := os.WriteFile(path, []byte(made.Files[name]), mode); err != nil {
			return changed, err
		}
		changed++
	}
	for _, name := range made.Stale {
		path := filepath.Join(self.Folder, filepath.FromSlash(name))
		if err := os.Remove(path); err != nil {
			return changed, err
		}
		changed++
		// a folder that still holds something stays
		_ = os.Remove(filepath.Dir(path))
	}
	return changed, nil
}

// Says which files are other than they should be, and changes none.
func (self *Generator) Differences(made *Made) []error {
	differences := []error{}
	for _, name := range slices.Sorted(mapKeys(made.Files)) {
		before, err := os.ReadFile(filepath.Join(self.Folder, filepath.FromSlash(name)))
		switch {
		case errors.Is(err, fs.ErrNotExist):
			differences = append(differences, fmt.Errorf("%s: missing", name))
		case err != nil:
			differences = append(differences, err)
		case string(before) != made.Files[name]:
			differences = append(differences, fmt.Errorf("%s: other than its case says", name))
		}
	}
	for _, name := range made.Stale {
		differences = append(differences, fmt.Errorf("%s: made by no case any longer", name))
	}
	return differences
}

// Encodes one of the examples' sources, with < and > as they are.
func encodeCaseFile(value any) (string, error) {
	encoded := &bytes.Buffer{}
	encoder := json.NewEncoder(encoded)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	err := encoder.Encode(value)
	return encoded.String(), err
}

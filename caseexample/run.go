package caseexample

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// What an example shows of its case's run, in the example's steady words. The generator writes it from a record.
type Run struct {
	Format int    `json:"format"`
	Case   string `json:"case"`
	Test   string `json:"test"`
	// The stack that the test ran on.
	Variant string `json:"variant,omitempty"`
	// Every command the person typed in the case, once each and sorted, whether the example shows it or not. A case that
	// types another one is found by this.
	Commands []string   `json:"commands"`
	Steps    []*RunStep `json:"steps"`
}

// What came of one of the example's steps.
type RunStep struct {
	Commands []*RunCommand `json:"commands,omitempty"`
	Screens  []*RunScreen  `json:"screens,omitempty"`
}

// A command as the person typed it, and what it printed, both in steady words.
type RunCommand struct {
	Typed   string `json:"typed"`
	Printed string `json:"printed,omitempty"`
}

// What one screen of a device showed.
type RunScreen struct {
	Device string `json:"device"`
	What   string `json:"what"`
	// What the case requires of the screen, or its whole text.
	Lines []string `json:"lines"`
}

// The parts of ur that a program runs and nobody types.
var unTypedParts = []string{"hook", "mcp", "relay", "daemon"}

// Whether a person would type the command: ur itself, and what one uses with it.
func isTyped(command string) bool {
	words := strings.Fields(command)
	if len(words) == 0 {
		return false
	}
	switch words[0] {
	case "ur":
		return len(words) == 1 || !slices.Contains(unTypedParts, words[1])
	case "git", "ssh", "scp", "curl", "docker", "claude", "codex":
		return true
	}
	return false
}

// Every command a person typed in the record, once each and sorted.
func (self *Example) commands(record *Record) []string {
	commands := []string{}
	for _, step := range record.Steps {
		if step.Kind == StepTyped && isTyped(step.Text) {
			commands = append(commands, self.Words(step.Text))
		}
	}
	slices.Sort(commands)
	return slices.Compact(commands)
}

// What ends the beginning of a command, in Types.
const typedRest = " …"

// Whether command is the one that typed, one of a step's Types, names.
func typedIs(typed string, command string) bool {
	if beginning, cut := strings.CutSuffix(typed, typedRest); cut {
		return command == beginning || strings.HasPrefix(command, beginning+" ")
	}
	return command == typed
}

// What the record has for each of the example's steps, and what it doesn't have. The commands must come in the example's
// order. A screen may stand anywhere: a case often reads its screens again at its end.
func (self *Example) RunOf(record *Record) (*Run, []string) {
	run := &Run{Format: RecordFormat, Case: self.Case, Test: self.Test, Variant: record.Variant(), Commands: self.commands(record), Steps: []*RunStep{}}
	missing := []string{}
	next, terminal := 0, ""
	for index, step := range self.Steps {
		ran := &RunStep{}
		run.Steps = append(run.Steps, ran)
		for _, typed := range step.Types {
			at, command := -1, &RunCommand{}
			for candidate := next; candidate < len(record.Steps); candidate++ {
				if each := record.Steps[candidate]; each.Kind == StepTyped {
					if command.Typed = self.Words(each.Text); typedIs(typed, command.Typed) {
						at = candidate
						break
					}
				}
			}
			if at < 0 {
				missing = append(missing, fmt.Sprintf("step %d: the case doesn't type %q there", index+1, typed))
				continue
			}
			next = at + 1
			if device := record.Steps[at].Device; self.Script && terminal != "" && device != terminal {
				missing = append(missing, fmt.Sprintf("step %d: script: %q is typed at another computer, which no one script can do", index+1, command.Typed))
			} else {
				terminal = device
			}
			for _, each := range record.Steps[next:] {
				if each.Of == at+1 {
					command.Printed = strings.Trim(self.Words(each.Text), "\n")
				}
			}
			ran.Commands = append(ran.Commands, command)
		}
		for _, show := range step.Shows {
			if screen := self.screen(record, show); screen != nil {
				ran.Screens = append(ran.Screens, screen)
			} else {
				missing = append(missing, fmt.Sprintf("step %d: %s never shows %q", index+1, show.Device, show.What))
			}
		}
	}
	return run, missing
}

// What the case requires of the screen that show names, or its last text. Nil where the record has none of it.
func (self *Example) screen(record *Record, show *ExampleShow) *RunScreen {
	screen := &RunScreen{Device: show.Device, What: show.What}
	shown := false
	for _, step := range record.Steps {
		if step.Device != show.Device || step.What != show.What {
			continue
		}
		switch {
		case step.Kind == StepShown:
			shown = true
			if show.Whole {
				screen.Lines = strings.Split(strings.Trim(self.Words(step.Text), "\n"), "\n")
			}
		case step.Kind == StepSays && !show.Whole:
			for _, part := range step.Parts {
				if line := strings.TrimSpace(self.Words(part)); !slices.Contains(screen.Lines, line) {
					screen.Lines = append(screen.Lines, line)
				}
			}
		}
	}
	if !shown || len(screen.Lines) == 0 {
		return nil
	}
	return screen
}

// What of the run no longer fits the example's steps, because the example was written anew after the run was taken.
func (self *Example) misfits(run *Run) []string {
	if run.Test != self.Test || self.Variant != "" && self.Variant != run.Variant {
		return []string{fmt.Sprintf("the run that is kept is one of %s %s", run.Test, run.Variant)}
	}
	if len(run.Steps) != len(self.Steps) {
		return []string{fmt.Sprintf("the run that is kept has %d steps, and the example %d", len(run.Steps), len(self.Steps))}
	}
	misfits := []string{}
	for index, step := range self.Steps {
		ran := run.Steps[index]
		same := slices.EqualFunc(step.Types, ran.Commands, func(typed string, command *RunCommand) bool { return typedIs(typed, command.Typed) }) &&
			slices.EqualFunc(step.Shows, ran.Screens, func(show *ExampleShow, screen *RunScreen) bool {
				return show.Device == screen.Device && show.What == screen.What
			})
		if !same {
			misfits = append(misfits, fmt.Sprintf("step %d: the run that is kept has other commands or screens", index+1))
		}
	}
	return misfits
}

// The file of the run that the example of caseId shows.
func runPath(examples string, caseId string) string {
	return filepath.Join(examples, CasesFolder, caseId+".run.json")
}

// Reads the run that the example of caseId shows, nil where none was recorded yet.
func ReadRun(examples string, caseId string) (*Run, error) {
	run := &Run{}
	if found, err := readCaseFile(runPath(examples, caseId), run); !found || err != nil {
		return nil, err
	}
	return run, nil
}

// Whether variant is the stack that an example shows with no word about it: a network that URnetwork hosts.
func isUsualVariant(variant string) bool {
	return variant == "" || variant == "default" || variant == "hosted"
}

// The record that the example shows, of a round's.
func (self *Example) recordOf(records []*Record) (*Record, error) {
	variants, shown := []string{}, []*Record{}
	for _, record := range records {
		if record.Case != self.Case || record.Test != self.Test {
			continue
		}
		variants = append(variants, record.Variant())
		if record.Variant() == self.Variant || self.Variant == "" && isUsualVariant(record.Variant()) {
			return record, nil
		}
		shown = append(shown, record)
	}
	switch {
	case len(shown) == 1 && self.Variant == "":
		return shown[0], nil
	case len(shown) == 0:
		return nil, fmt.Errorf("%s was green and left no record: %s wasn't set, or names another folder", self.Test, RecordsEnv)
	}
	return nil, fmt.Errorf("variant: say which of %s is shown", strings.Join(variants, ", "))
}

// Holds what a case just did to its example: what the example says that the case no longer does, and each command that
// one of them has and the other hasn't. A case with no example, a test that isn't the example's own, and another stack's
// run are held to nothing.
func Check(examples string, record *Record) ([]string, error) {
	if _, err := os.Stat(filepath.Join(examples, CasesFolder)); err != nil {
		return nil, fmt.Errorf("the examples: %w", err)
	}
	example, err := ReadExample(examples, record.Case)
	if example == nil || err != nil || example.Test != record.Test {
		return nil, err
	}
	before, err := ReadRun(examples, record.Case)
	if err != nil {
		return nil, err
	}
	switch variant := record.Variant(); {
	case example.Variant != "" && example.Variant != variant,
		example.Variant == "" && before != nil && before.Variant != variant && !(isUsualVariant(before.Variant) && isUsualVariant(variant)),
		example.Variant == "" && before == nil && !isUsualVariant(variant):
		return nil, nil
	}
	now, differences := example.RunOf(record)
	if before == nil {
		return differences, nil
	}
	for _, command := range now.Commands {
		if !slices.Contains(before.Commands, command) {
			differences = append(differences, fmt.Sprintf("the case types %q, which its example doesn't know", command))
		}
	}
	for _, command := range before.Commands {
		if !slices.Contains(now.Commands, command) {
			differences = append(differences, fmt.Sprintf("the case no longer types %q", command))
		}
	}
	return differences, nil
}

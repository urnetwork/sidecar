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

// Everything that the run holds, a line for each command and all that was printed and shown.
func (self *Run) text() string {
	lines := slices.Clone(self.Commands)
	for _, step := range self.Steps {
		for _, command := range step.Commands {
			lines = append(lines, command.Typed, command.Printed)
		}
		for _, screen := range step.Screens {
			lines = append(lines, screen.Lines...)
		}
	}
	return strings.Join(lines, "\n")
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

// Whether output, a "device: what", is named for the command typed: by its first words, or by the script that it runs.
func outputIsOf(output string, typed string) bool {
	_, what, found := strings.Cut(output, ": ")
	words := strings.Fields(strings.TrimPrefix(typed, "sudo "))
	if !found || len(words) == 0 {
		return false
	}
	if words[0] == "curl" {
		return slices.ContainsFunc(words, func(word string) bool {
			name := word[strings.LastIndex(word, "/")+1:]
			return strings.HasSuffix(name, ".sh") && strings.Contains(what, name)
		})
	}
	return strings.Contains(what, strings.Join(words[:min(2, len(words))], " "))
}

// What stands in Types for the words that the record has.
const typedAny = "…"

// The folder that git is told to work in, which a person who stands in it leaves out.
var gitFolder = atFirstUse(`^git -C (?:'[^']*'|\S+) `)

// Whether command is the one that typed, one of a step's Types, names.
func typedIs(typed string, command string) bool {
	if command == typed {
		return true
	}
	// neither how a shell quotes a word nor the folder that git works in makes it another command
	plain := func(text string) string {
		return strings.Join(strings.Fields(strings.NewReplacer("'", "", `"`, "").Replace(gitFolder().ReplaceAllString(text, "git "))), " ")
	}
	typed, command = plain(typed), plain(command)
	if beginning, cut := strings.CutSuffix(typed, " "+typedAny); cut {
		if command == beginning {
			return true
		}
	}
	parts := strings.Split(typed, typedAny)
	rest, found := strings.CutPrefix(command, parts[0])
	for index, part := range parts[1:] {
		if !found || rest == "" {
			return false
		}
		// a … takes one character at least, and the last part stands at the very end
		if index == len(parts)-2 {
			return part == "" || strings.HasSuffix(rest[1:], part)
		}
		_, rest, found = strings.Cut(rest[1:], part)
	}
	return found && rest == ""
}

// How a program asks for the answer that a person reads as text. The page has the command as the person types it, and
// no answer of it.
const asJson = " --json"

// What ur says to a program that has no terminal to answer at. A case shows so what an agent is told, and types the
// command again as the person.
const noTerminal = ": this needs a terminal: "

// What the command at index printed, in the record's own words.
func (self *Record) printed(index int) string {
	printed := ""
	for _, each := range self.Steps[index+1:] {
		if each.Kind == StepPrinted && each.Of == index+1 {
			printed = each.Text
		}
	}
	return printed
}

// What the record has for each of the example's steps, and what it doesn't have. The commands must come in the example's
// order. A screen may stand anywhere: a case often reads its screens again at its end.
func (self *Example) RunOf(record *Record) (*Run, []string) {
	self = self.withNamesOf(record)
	run := &Run{Format: RecordFormat, Case: self.Case, Test: self.Test, Variant: record.Variant(), Commands: self.commands(record), Steps: []*RunStep{}}
	missing := []string{}
	next, terminal := 0, ""
	for index, step := range self.Steps {
		ran := &RunStep{}
		run.Steps = append(run.Steps, ran)
		for order, typed := range step.Types {
			at, command, prints := -1, &RunCommand{}, ""
			if order < len(step.Outputs) && step.Outputs[order] != "" {
				device, what, _ := strings.Cut(step.Outputs[order], ": ")
				text, requires, found := self.output(record, device, what)
				if !found {
					missing = append(missing, fmt.Sprintf("step %d: %s never shows %q", index+1, device, what))
					continue
				}
				command.Typed = typed
				if !step.Quiet {
					command.Printed = self.shownText(text, requires...)
				}
				ran.Commands = append(ran.Commands, command)
				continue
			}
			if order < len(step.Prints) {
				prints = step.Prints[order]
			}
			for candidate := next; candidate < len(record.Steps); candidate++ {
				each := record.Steps[candidate]
				if each.Kind != StepTyped || typedIs(typed, self.Words(each.Text)) == typedIs(typed+asJson, self.Words(each.Text)) {
					continue
				}
				printed := record.printed(candidate)
				if prints == "" && !strings.Contains(printed, noTerminal) || prints != "" && strings.Contains(self.Words(printed), prints) {
					at, command.Typed = candidate, self.Words(each.Text)
					if inJson := typedIs(typed+asJson, command.Typed); inJson {
						command.Typed = strings.TrimSuffix(command.Typed, asJson)
					} else if !step.Quiet {
						command.Printed = self.shownText(printed)
					}
					break
				}
			}
			if at < 0 {
				said := ""
				if prints != "" {
					said = fmt.Sprintf(" with an answer that has %q", prints)
				}
				missing = append(missing, fmt.Sprintf("step %d: the case doesn't type %q there%s", index+1, typed, said))
				continue
			}
			next = at + 1
			if device := record.Steps[at].Device; self.Script && terminal != "" && device != terminal {
				missing = append(missing, fmt.Sprintf("step %d: script: %q is typed at another computer, which no one script can do", index+1, command.Typed))
			} else {
				terminal = device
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

// The first text that device showed as what, and the parts of it that the case requires.
func (self *Example) output(record *Record, device string, what string) (string, []string, bool) {
	text, requires, found := "", []string{}, false
	for _, step := range record.Steps {
		switch {
		case step.Device != device || step.What != what:
		case step.Kind == StepShown && found:
			return text, requires, true
		case step.Kind == StepShown:
			text, found = step.Text, true
		case step.Kind == StepSays:
			requires = append(requires, step.Parts...)
		}
	}
	return text, requires, found
}

// The most lines of an output that an example shows, and how many of them are its end.
const (
	shownLineCount    = 30
	shownEndLineCount = 6
)

// What an example shows of a command's output: nothing where it holds words of the test's own, and of a long one its
// beginning and its end, with the lines between that have what the case requires.
func (self *Example) shownText(printed string, requires ...string) string {
	text := strings.Trim(self.Words(printed), "\n")
	if testsOwnText().MatchString(text) {
		return ""
	}
	lines := strings.Split(text, "\n")
	if len(lines) <= shownLineCount {
		return text
	}
	shown, cut := []string{}, false
	for index, line := range lines {
		required := slices.ContainsFunc(requires, func(part string) bool { return part != "" && strings.Contains(line, self.Words(part)) })
		if index < shownLineCount-shownEndLineCount || len(lines)-shownEndLineCount <= index || required {
			shown, cut = append(shown, line), false
		} else if !cut {
			shown, cut = append(shown, typedAny), true
		}
	}
	return strings.Join(shown, "\n")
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
	if run.Test != self.Test || self.Variant != "" && run.Variant != "" && self.Variant != run.Variant {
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
	case len(shown) == 1 && (self.Variant == "" || shown[0].Variant() == ""):
		// a test that runs on one stack alone doesn't always say which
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
	case example.Variant != "" && variant != "" && example.Variant != variant,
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

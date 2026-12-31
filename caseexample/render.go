package caseexample

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// What the generator knows beside the examples.
type Rules struct {
	// The app's own word for a localization key.
	Word func(key string) (string, error)
	// The names of the machine that runs this, which no example may hold.
	MachineNames []string
	// The list a recovery code is made of.
	RecoveryWords []string
}

// What text holds that no example may, as errors that say where.
func (self *Rules) refuse(where string, text string) []error {
	problems := []error{}
	for _, finding := range refused(text, self.MachineNames, self.RecoveryWords) {
		problems = append(problems, fmt.Errorf("%s holds %s", where, finding))
	}
	return problems
}

// The name of the files that are made for an example.
const (
	readmeName = "README.md"
	scriptName = "run.sh"
)

// What stands in an example whose case has no green run yet.
const notRecorded = "**Not recorded yet.** The commands are the ones this example's own test runs. What they print, and the rest of a command that ends in `…`, follows from its first green run."

// Collects the lines of a page, with one empty line between its parts.
type page struct {
	parts []string
}

// Adds a part of text, without the space around it.
func (self *page) add(format string, args ...any) {
	self.parts = append(self.parts, strings.TrimSpace(fmt.Sprintf(format, args...)))
}

// Adds what was typed or printed as it is, in a fence that the text can't close.
func (self *page) addFence(language string, text string) {
	self.parts = append(self.parts, "```"+language+"\n"+strings.ReplaceAll(text, "```", "'''")+"\n```")
}

// The page so far, its parts an empty line apart.
func (self *page) text() string {
	return strings.Join(self.parts, "\n\n") + "\n"
}

var somePrice = atFirstUse(`\$\d`)

// Makes the files of an example, by name. run is nil where the case has no green run yet, and waits has a sentence for each
// thing that isn't open yet.
func Render(example *Example, run *Run, waits []string, rules *Rules) (map[string]string, error) {
	problems := []error{}
	problem := func(err error) { problems = append(problems, fmt.Errorf("%s: %w", example.Case, err)) }
	words := func(text string) string {
		return wordKeyForm().ReplaceAllStringFunc(strings.TrimSpace(text), func(form string) string {
			word, err := rules.Word(wordKeyForm().FindStringSubmatch(form)[1])
			if err != nil {
				problem(err)
				return form
			}
			return "**" + strings.Join(strings.Fields(word), " ") + "**"
		})
	}
	if run != nil {
		for _, misfit := range example.misfits(run) {
			problem(errors.New(misfit))
		}
		if 0 < len(problems) {
			return nil, errors.Join(problems...)
		}
	}

	readme := &page{}
	readme.add("# %s", example.Title)
	if 0 < len(waits) {
		readme.add("> **Not yet.** %s", strings.Join(waits, " "))
	}
	readme.add("%s", words(example.Gives))
	if run == nil {
		readme.add("> %s", notRecorded)
	}
	if example.Broke != "" {
		readme.add("## What goes wrong")
		readme.add("%s", words(example.Broke))
	}
	readme.add("## What you need")
	needs := []string{}
	for _, need := range example.Needs {
		needs = append(needs, "- "+words(need))
	}
	if len(needs) == 0 {
		needs = append(needs, "- A URnetwork account")
	}
	readme.add("%s", strings.Join(needs, "\n"))
	if example.Costs != "" {
		readme.add("## What it may cost")
		readme.add("%s", words(example.Costs))
	}
	if example.Broke == "" {
		readme.add("## Steps")
	} else {
		readme.add("## What you see and do")
	}
	for index, step := range example.Steps {
		readme.add("### Step %d", index+1)
		readme.add("%s", words(step.Do))
		typed, printed, screens := step.Types, []string{}, []*RunScreen{}
		if run != nil {
			typed, screens = []string{}, run.Steps[index].Screens
			for _, command := range run.Steps[index].Commands {
				typed = append(typed, command.Typed)
				if command.Printed != "" {
					printed = append(printed, command.Printed)
				}
			}
		}
		if 0 < len(typed) {
			readme.addFence("sh", strings.Join(typed, "\n"))
		}
		if 0 < len(printed) && !step.Quiet {
			readme.add("It prints:")
			readme.addFence("text", strings.Join(printed, "\n"))
		}
		if step.See != "" {
			readme.add("%s", words(step.See))
		}
		for _, screen := range screens {
			readme.add("On %s:", cmp.Or(onDevice(step, screen), "the "+strings.TrimPrefix(screen.Device, "the ")))
			readme.addFence("text", strings.Join(screen.Lines, "\n"))
		}
	}
	readme.add("## Undo it")
	readme.add("%s", words(example.Undo))

	files := map[string]string{}
	if example.Script && run != nil {
		script, err := renderScript(example, run)
		if err != nil {
			problem(err)
		}
		files[scriptName] = script
		readme.add("The commands of all steps are in [run.sh](run.sh). Set the values it asks for first.")
	}
	readme.add("---")
	prices := ""
	if run != nil && somePrice().MatchString(run.text()) {
		prices = " Prices and amounts in the output are that run's, and yours can differ."
	}
	readme.add("URnetwork's test %s does these steps before each release, and this page is made from its run.%s To change the text, edit `.cases/%s.json`.", example.Case, prices, example.Case)
	files[readmeName] = readme.text()

	for _, name := range slices.Sorted(mapKeys(files)) {
		for _, err := range rules.refuse(name, files[name]) {
			problem(err)
		}
	}
	return files, errors.Join(problems...)
}

// What the example calls the device of screen, empty where it leaves the record's own name.
func onDevice(step *ExampleStep, screen *RunScreen) string {
	for _, show := range step.Shows {
		if show.Device == screen.Device && show.What == screen.What {
			return show.On
		}
	}
	return ""
}

// A value that the person who runs a script knows: <your-network>. Any other is in what an earlier command printed.
var (
	scriptValue      = atFirstUse(`<your(-[a-z0-9]+)+>`)
	scriptOtherValue = atFirstUse(`<[a-z0-9]+(-[a-z0-9]+)*>`)
)

// The commands of all steps as a script that stops at the first one that fails, and that asks for the values it needs.
func renderScript(example *Example, run *Run) (string, error) {
	problems, names, body := []error{}, []string{}, []string{}
	for index, step := range run.Steps {
		if len(step.Commands) == 0 {
			continue
		}
		body = append(body, "", fmt.Sprintf("# Step %d", index+1))
		for _, command := range step.Commands {
			line := scriptLine(command.Typed, func(name string) {
				if !slices.Contains(names, name) {
					names = append(names, name)
				}
			})
			if other := scriptOtherValue().FindString(line); other != "" {
				problems = append(problems, fmt.Errorf("script: step %d takes %s, which only an earlier command's output has", index+1, other))
			}
			body = append(body, line)
		}
	}
	head := []string{"#!/bin/sh", "# " + example.Title + ". README.md says what each step does.", "set -eu"}
	if 0 < len(names) {
		head = append(head, "")
	}
	for _, name := range names {
		head = append(head, fmt.Sprintf(`: "${%s:?set it to %s}"`, name, strings.ToLower(strings.ReplaceAll(name, "_", " "))))
	}
	return strings.Join(append(head, body...), "\n") + "\n", errors.Join(problems...)
}

// The command with each value of the person's as a variable in double quotes, wherever in the command's quotes it stood.
func scriptLine(command string, uses func(name string)) string {
	line, quote := &strings.Builder{}, byte(0)
	for at := 0; at < len(command); {
		if found := scriptValue().FindStringIndex(command[at:]); found != nil && found[0] == 0 {
			name := strings.ToUpper(strings.ReplaceAll(strings.Trim(command[at:at+found[1]], "<>"), "-", "_"))
			uses(name)
			switch quote {
			case '\'':
				line.WriteString(`'"${` + name + `}"'`)
			case '"':
				line.WriteString(`${` + name + `}`)
			default:
				line.WriteString(`"${` + name + `}"`)
			}
			at += found[1]
			continue
		}
		switch letter := command[at]; {
		case letter == '\\' && quote != '\'' && at+1 < len(command):
			line.WriteByte(letter)
			at++
		case letter == quote:
			quote = 0
		case quote == 0 && (letter == '\'' || letter == '"'):
			quote = letter
		}
		line.WriteByte(command[at])
		at++
	}
	return line.String()
}

// One area of the examples: what a new person looks for.
type Area struct {
	// The folder, and the beginning of its examples' folders.
	Folder string `json:"folder"`
	Title  string `json:"title"`
	// One or two sentences on what one does here.
	About string `json:"about"`
	// The test design's families whose cases belong here, unless an example says otherwise.
	Families []string `json:"families"`
}

// The text up to the end of its first sentence, on one line.
func firstSentence(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if at := strings.Index(text, ". "); 0 <= at {
		text = text[:at+1]
	}
	return text
}

// Makes the examples' first page: intro, and a table for each area with the examples that were recorded.
func RenderIndex(intro string, areas []*Area, examples []*Example, waits map[string][]string, recorded func(example *Example) bool, rules *Rules) (string, error) {
	index, problems, any := &page{}, []error{}, false
	index.add("%s", intro)
	for _, area := range areas {
		rows, broken := []string{}, []string{}
		inArea := slices.DeleteFunc(slices.Clone(examples), func(example *Example) bool {
			return !strings.HasPrefix(example.Folder, area.Folder+"/") || !recorded(example)
		})
		slices.SortFunc(inArea, func(a *Example, b *Example) int { return cmp.Compare(a.Title, b.Title) })
		for _, example := range inArea {
			text := firstSentence(example.Gives)
			if says := waits[example.Case]; 0 < len(says) {
				text += " **Not yet.** " + strings.Join(says, " ")
			}
			gives := wordKeyForm().ReplaceAllStringFunc(text, func(form string) string {
				word, err := rules.Word(wordKeyForm().FindStringSubmatch(form)[1])
				if err != nil {
					problems = append(problems, err)
				}
				return word
			})
			row := fmt.Sprintf("| [%s](%s/%s) | %s |", cell(example.Title), example.Folder, readmeName, cell(gives))
			if example.Broke == "" {
				rows = append(rows, row)
			} else {
				broken = append(broken, row)
			}
		}
		if len(rows)+len(broken) == 0 {
			continue
		}
		any = true
		index.add("## %s", area.Title)
		index.add("%s", area.About)
		if 0 < len(rows) {
			index.add("| Example | What you get |\n| --- | --- |\n%s", strings.Join(rows, "\n"))
		}
		if 0 < len(broken) {
			index.add("When something goes wrong:")
			index.add("| Example | What you see |\n| --- | --- |\n%s", strings.Join(broken, "\n"))
		}
	}
	if !any {
		index.add("The examples are listed here once each has been recorded from a green run of its test.")
	}
	// a folder's name is no key, however long it is
	problems = append(problems, rules.refuse(readmeName, regexp.MustCompile(`\]\([^)]*\)`).ReplaceAllString(index.text(), "]"))...)
	return index.text(), errors.Join(problems...)
}

// text for a table's cell.
func cell(text string) string {
	return strings.ReplaceAll(strings.Join(strings.Fields(text), " "), "|", `\|`)
}

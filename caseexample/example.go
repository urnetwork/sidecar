package caseexample

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	// The examples' folder, that a case is held to as it ends. Unset, none is.
	ExamplesEnv = "SIDECAR_E2E_EXAMPLES"
	// Set, a case that no longer does what its example says fails. Unset, the test's log says so.
	ExamplesMustEnv = "SIDECAR_E2E_EXAMPLES_MUST"
	// What starts a line about a case that differs from its example.
	DifferenceMarker = "SIDECAR_E2E_EXAMPLE"
)

// Where the examples' own sources stand, in the examples' folder: <case>.json, which a person writes, and
// <case>.run.json, which the generator takes from a record.
const CasesFolder = ".cases"

// What starts a text that Draft took from the case's test design, for the author to write anew.
const DraftMark = "DRAFT: "

// What a person wrote about one case. Do, See and the other texts name what the app's own words are by their
// localization key, as [[sidecar_storage_title]], so that a changed word shows up.
type Example struct {
	// The case and the test whose run is shown.
	Case string `json:"case"`
	Test string `json:"test"`
	// The stack whose run is shown, where the test runs on several and it isn't the hosted one: store, island.
	Variant string `json:"variant,omitempty"`
	// Where the example stands, as area/name, in words a new person looks for.
	Folder string `json:"folder"`
	Title  string `json:"title"`
	// What one gets, in one to three sentences.
	Gives string `json:"gives"`
	// What one needs: a plan, devices, an account elsewhere.
	Needs []string `json:"needs"`
	// What it may cost, where it costs anything.
	Costs string `json:"costs,omitempty"`
	// What of URnetwork's or of another company's it takes, by the names in waits.json. While one of them isn't open, its
	// sentence stands at the top of the page and beside the example in the table.
	Waits []string `json:"waits,omitempty"`
	// What went wrong, where the case breaks something: "Your laptop dies in the middle of a push". Such an example says what
	// a person sees and does then, and has no script.
	Broke string         `json:"broke,omitempty"`
	Steps []*ExampleStep `json:"steps"`
	// How to undo it.
	Undo string `json:"undo"`
	// Whether run.sh is made of the commands, for a case that a person would run from a file.
	Script bool `json:"script,omitempty"`
	// What this case's own names are called, before the words that every case has.
	Placeholders []*Placeholder `json:"placeholders,omitempty"`
}

// One step: what the person does, the commands it takes, and what they see.
type ExampleStep struct {
	Do string `json:"do"`
	// The commands, as the record has them once its ids and names are steady words (Words). Their output comes from the
	// record. A … stands for one or more words that come from the record too: at the end for the rest of the command, if it
	// has any, and before it for what stands there.
	Types []string `json:"types,omitempty"`
	// For each of Types, a part of what it prints, which tells the run of it that is meant from others of the same command:
	// a case often tries first what is refused. An empty one, or none, takes the first run.
	Prints []string `json:"prints,omitempty"`
	// For each of Types, the screen that has what it printed, as "device: what", where the case ran it on a machine of its
	// own and its record has the command only as the screen's name. An empty one, or none, is a command that was typed.
	Outputs []string `json:"outputs,omitempty"`
	// Leaves out what the commands print, where it is long and the step's See says what counts.
	Quiet bool   `json:"quiet,omitempty"`
	See   string `json:"see,omitempty"`
	// What the case requires of a screen, or the whole of it.
	Shows []*ExampleShow `json:"shows,omitempty"`
}

// A screen, by the names that the record has for the device and for what it shows.
type ExampleShow struct {
	Device string `json:"device"`
	What   string `json:"what"`
	// Whose device it is to the reader, such as "your colleague's laptop", where the record names a person's.
	On string `json:"on,omitempty"`
	// Shows the text of the screen in place of the parts the case requires of it.
	Whole bool `json:"whole,omitempty"`
}

// What stands in the example for each text that Pattern, a regular expression, finds. Where Pattern has a group, the group
// alone is replaced, and what is around it says where: "ur://[^/ ]+/([^ ]+)".
type Placeholder struct {
	Pattern string `json:"pattern"`
	Is      string `json:"is"`
}

var (
	caseIdPattern = atFirstUse(`^[A-Z][A-Z0-9]*-[0-9]+$`)
	folderPattern = atFirstUse(`^[a-z0-9]+(-[a-z0-9]+)*/[a-z0-9]+(-[a-z0-9]+)*$`)
	wordKeyForm   = atFirstUse(`\[\[([^\]]*)\]\]`)
)

// Reads the example of caseId in the examples' folder, nil where it has none.
func ReadExample(examples string, caseId string) (*Example, error) {
	if !caseIdPattern().MatchString(caseId) {
		return nil, nil
	}
	example := &Example{}
	if found, err := readCaseFile(filepath.Join(examples, CasesFolder, caseId+".json"), example); !found || err != nil {
		return nil, err
	}
	if example.Case != caseId {
		return nil, fmt.Errorf("%s.json is the example of %q", caseId, example.Case)
	}
	return example, example.check()
}

// Decodes one of the examples' sources, and refuses a field it doesn't know: a misspelt one would be left out unsaid.
func readCaseFile(path string, value any) (bool, error) {
	encoded, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return false, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return true, nil
}

// What is missing or wrong in what a person wrote, all of it at once.
func (self *Example) check() error {
	problems := []error{}
	require := func(ok bool, format string, args ...any) {
		if !ok {
			problems = append(problems, fmt.Errorf(self.Case+": "+format, args...))
		}
	}
	require(self.Test != "", "test: which test's run is shown")
	require(folderPattern().MatchString(self.Folder), "folder: %q is no area/name in small letters, digits and hyphens", self.Folder)
	require(0 < len(self.Steps), "steps: none")
	for name, text := range map[string]string{"title": self.Title, "gives": self.Gives, "undo": self.Undo} {
		require(strings.TrimSpace(text) != "", "%s: empty", name)
		require(!strings.HasPrefix(text, DraftMark), "%s: still the draft's text", name)
	}
	require(!strings.Contains(self.Title, "\n") && !strings.Contains(self.Title, "[["), "title: one line, with no key in it")
	require(self.Needs != nil, "needs: say what one needs, or [] for nothing but an account")
	for index, step := range self.Steps {
		require(strings.TrimSpace(step.Do) != "", "step %d: do is empty", index+1)
		require(!strings.HasPrefix(step.Do, DraftMark), "step %d: still the draft's text", index+1)
		require(!strings.HasPrefix(strings.TrimSpace(step.Do), "$"), "step %d: a command belongs into types", index+1)
		require(!slices.Contains(step.Types, ""), "step %d: an empty command", index+1)
		require(len(step.Prints) <= len(step.Types) && len(step.Outputs) <= len(step.Types), "step %d: prints and outputs: more than it types", index+1)
		for order, output := range step.Outputs {
			require(output == "" || order < len(step.Types) && outputIsOf(output, step.Types[order]), "step %d: outputs: %q isn't named for its command", index+1, output)
		}
		for _, show := range step.Shows {
			require(show.On != "" || !strings.Contains(show.Device, "'s"), "step %d: on: say whose device %q is to the reader", index+1, show.Device)
		}
	}
	require(!self.Script || self.Broke == "", "script: what goes wrong is told, not run")
	require(!self.Script || slices.ContainsFunc(self.Steps, func(step *ExampleStep) bool { return 0 < len(step.Types) }), "script: no step types a command")
	for index, need := range self.Needs {
		require(strings.TrimSpace(need) != "" && !strings.HasPrefix(need, DraftMark), "needs: %d is empty or still the draft's text", index+1)
	}
	for _, placeholder := range self.Placeholders {
		_, err := regexp.Compile(placeholder.Pattern)
		require(err == nil && placeholder.Pattern != "", "placeholders: %q is no regular expression", placeholder.Pattern)
		require(placeholderForm().MatchString(placeholder.Is), "placeholders: %q isn't written <like-this>", placeholder.Is)
	}
	return errors.Join(problems...)
}

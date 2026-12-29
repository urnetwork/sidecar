package cli

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/urhelp"
	"github.com/urnetwork/sidecar/urhelp/urhelptest"
)

const (
	// Set, a command without its text fails the test, and doesn't only show in its log.
	testUrHelpCompleteEnv = "UR_HELP_COMPLETE"
	// Set to a file's name, the usage lines are written there, for the check that a writer runs without this program.
	testUrHelpUsageEnv = "UR_HELP_USAGE"
)

// Every command with its usage lines, those that agents alone have among them.
func testUrHelpUsages() []*urhelptest.Usage {
	usages := []*urhelptest.Usage{}
	agents := urAgentUsages()
	for name, command := range urCommands {
		usages = append(usages, &urhelptest.Usage{
			Name: name, Usage: strings.TrimRight(urHelpUsage(command)+"\n"+agents[name], "\n"), Summary: command.summary, Raw: command.raw != nil,
		})
	}
	for name, usage := range agents {
		if urCommands[name] == nil {
			usages = append(usages, &urhelptest.Usage{Name: name, Usage: strings.TrimRight(usage, "\n")})
		}
	}
	slices.SortFunc(usages, func(a *urhelptest.Usage, b *urhelptest.Usage) int { return strings.Compare(a.Name, b.Name) })
	return usages
}

// Every command and every one below it has its text, with each option that it takes, and no text names what ur doesn't
// have. Every example is one that ur takes.
func TestUrHelpTexts(t *testing.T) {
	missing := []string{}
	for _, finding := range urhelptest.Check(&urhelptest.Args{Book: urhelp.Embedded(), Commands: urHelpCommands(), Parse: urParses}) {
		if finding.Kind == urhelptest.KindNoText {
			missing = append(missing, finding.Problem)
			continue
		}
		t.Error(finding)
	}
	if 0 < len(missing) {
		report := t.Logf
		if os.Getenv(testUrHelpCompleteEnv) != "" {
			report = t.Errorf
		}
		report("%d commands have no text yet:\n%s", len(missing), strings.Join(missing, "\n"))
	}
}

// Writes the usage lines where the environment names a file.
func TestUrHelpUsageFile(t *testing.T) {
	name := os.Getenv(testUrHelpUsageEnv)
	if name == "" {
		t.Skip("no file is asked for")
	}
	content, err := json.MarshalIndent(testUrHelpUsages(), "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, append(content, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The usage lines that help shows are those that the program parses: the check's own reading of each has the same command.
func TestUrHelpUsageIsTheProgramsOwn(t *testing.T) {
	commands := urhelptest.Commands(testUrHelpUsages())
	for name, command := range urHelpCommands() {
		if commands[name] == nil || commands[name].Usage() != command.Usage() || len(commands[name].All()) != len(command.All()) {
			t.Errorf("ur %s differs", name)
		}
		if len(command.Forms)+len(command.Commands) == 0 {
			t.Errorf("ur %s has no usage line that reads", name)
		}
	}
}

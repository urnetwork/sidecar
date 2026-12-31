package caseexample

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Rules with one word of the app's, and one name of the machine's.
func testRules() *Rules {
	return &Rules{
		Word: func(key string) (string, error) {
			if key == "devices_title" {
				return "Devices", nil
			}
			return "", errors.New("no such word: " + key)
		},
		MachineNames: []string{"builder-seven"},
	}
}

// A folder with one example, whose test was green in round, and the generator that keeps it.
func newTestGenerator(t *testing.T, round string, change func(example *Example)) *Generator {
	t.Helper()
	folder, _ := writeTestExample(t, change)
	for name, text := range map[string]string{
		areasName: `[{"folder": "start", "title": "Get started", "about": "Your first devices.", "families": ["START"]}]`,
		introName: "# Sidecar\n\nWhat it is for.\n",
	} {
		if err := os.WriteFile(filepath.Join(folder, CasesFolder, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	record := recordTestRun("dana-0123456789abcdef")
	record.Case, record.Test, record.Passed = "START-1", "TestE2eUserStart1", true
	generator := &Generator{Folder: folder, Rules: testRules(), Tests: map[string]string{"START-1": "TestE2eUserStart1"}}
	if round != "" {
		generator.Records, generator.Results = []*Record{record}, Results{}
		if err := generator.Results.Read(strings.NewReader(round)); err != nil {
			t.Fatal(err)
		}
	}
	return generator
}

func makeAndWrite(t *testing.T, generator *Generator) *Made {
	t.Helper()
	made, err := generator.Make()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := generator.Write(made); err != nil {
		t.Fatal(err)
	}
	return made
}

func readMade(t *testing.T, generator *Generator, name string) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(generator.Folder, filepath.FromSlash(name)))
	if err != nil {
		return ""
	}
	return string(text)
}

const greenRound = "=== RUN   TestE2eUserStart1\n    --- PASS: TestE2eUserStart1/part (0.10s)\n--- PASS: TestE2eUserStart1 (61.20s)\n"

func TestResultsAreGreenOnlyToTheVeryEnd(t *testing.T) {
	for name, each := range map[string]struct {
		round string
		green bool
	}{
		"passed":            {greenRound, true},
		"failed":            {"=== RUN   TestE2eUserStart1\n--- FAIL: TestE2eUserStart1 (1.00s)\n", false},
		"skipped":           {"=== RUN   TestE2eUserStart1\n--- SKIP: TestE2eUserStart1 (1.00s)\n", false},
		"stopped":           {"=== RUN   TestE2eUserStart1\npanic: test timed out after 20m0s\n", false},
		"passed, then not":  {greenRound + "=== RUN   TestE2eUserStart1\n--- FAIL: TestE2eUserStart1 (1.00s)\n", false},
		"passed, stopped":   {greenRound + "=== RUN   TestE2eUserStart1\n", false},
		"only a subtest":    {"=== RUN   TestE2eUserStart1/part\n    --- PASS: TestE2eUserStart1/part (0.10s)\n", false},
		"another test":      {"=== RUN   TestE2eUserStart11\n--- PASS: TestE2eUserStart11 (0.10s)\n", false},
		"after a long line": {strings.Repeat("x", 200*1024) + "\n" + greenRound, true},
	} {
		results := Results{}
		if err := results.Read(strings.NewReader(each.round)); err != nil {
			t.Fatal(err)
		}
		for _, test := range []string{"TestE2eUserStart1", "TestE2eUserStart1/AtOnce"} {
			if green := results.Green(test); green != each.green {
				t.Errorf("%s: %s: green is %t", name, test, green)
			}
		}
	}
}

// What isn't open yet stands at the top of its pages and in the table, until waits.json says that it is.
func TestPageSaysWhatItWaitsFor(t *testing.T) {
	generator := newTestGenerator(t, greenRound, func(example *Example) { example.Waits = []string{"seller"} })
	write := func(waits string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(generator.Folder, CasesFolder, waitsName), []byte(waits), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	const says = "**Not yet.** Works once a seller of models is open."
	for _, open := range []bool{false, true} {
		write(fmt.Sprintf(`[{"name": "seller", "says": "Works once a seller of models is open.", "open": %t}]`, open))
		if made := makeAndWrite(t, generator); 0 < len(made.Problems) {
			t.Fatal(made.Problems)
		}
		for _, name := range []string{"start/first-computer/README.md", "README.md"} {
			if text := readMade(t, generator, name); strings.Contains(text, says) == open {
				t.Errorf("open %t: %s:\n%s", open, name, text)
			}
		}
	}
	write(`[{"name": "buyer", "says": "It will work soon.", "open": false}]`)
	made, err := generator.Make()
	if err != nil {
		t.Fatal(err)
	}
	if problems := errors.Join(made.Problems...).Error(); !strings.Contains(problems, `has no "seller"`) || !strings.Contains(problems, `starts with "Works once"`) {
		t.Errorf("problems %s", problems)
	}
}

// All of a run is published, so a secret in it is refused though no page shows it.
func TestRunThatHoldsASecretIsRefused(t *testing.T) {
	generator := newTestGenerator(t, greenRound, nil)
	record := generator.Records[0]
	record.Steps = append(record.Steps, &Step{Kind: StepTyped, Device: "terminal", Text: "ur note 'my key is ghp_R7tK2mQ9xV4bN8cL1wZ6yH3dF5gJ0sPaUeIo'"})
	made, err := generator.Make()
	if err != nil {
		t.Fatal(err)
	}
	if len(made.Problems) == 0 || !strings.Contains(errors.Join(made.Problems...).Error(), "the run holds an api key") || 0 < len(made.Recorded) {
		t.Errorf("recorded %v, problems %v", made.Recorded, made.Problems)
	}
}

func TestOnlyAGreenRunIsShown(t *testing.T) {
	generator := newTestGenerator(t, "", nil)
	made := makeAndWrite(t, generator)
	if 0 < len(made.Problems) || !slices.Equal(made.Unrecorded, []string{"START-1"}) {
		t.Fatalf("problems %v, unrecorded %v", made.Problems, made.Unrecorded)
	}
	page := readMade(t, generator, "start/first-computer/README.md")
	if !strings.Contains(page, "Not recorded yet") || !strings.Contains(page, "ur login --name <your-network>") || strings.Contains(page, "It prints") {
		t.Errorf("the page without a run:\n%s", page)
	}
	if index := readMade(t, generator, "README.md"); strings.Contains(index, "first-computer") {
		t.Errorf("an example with no run is in the table:\n%s", index)
	}

	green := newTestGenerator(t, greenRound, nil)
	green.Folder = generator.Folder
	if made := makeAndWrite(t, green); 0 < len(made.Problems) || !slices.Equal(made.Recorded, []string{"START-1"}) {
		t.Fatalf("problems %v, recorded %v", made.Problems, made.Recorded)
	}
	page = readMade(t, generator, "start/first-computer/README.md")
	if strings.Contains(page, "Not recorded yet") || !strings.Contains(page, "It prints:\n\n```text\nSigned in") {
		t.Errorf("the page with a run:\n%s", page)
	}
	if index := readMade(t, generator, "README.md"); !strings.Contains(index, "| [Add your first computer](start/first-computer/README.md) | Your computer is on your network. |") {
		t.Errorf("the table lacks it:\n%s", index)
	}
	// with no round at hand the run stays, and nothing differs
	made, err := generator.Make()
	if err != nil {
		t.Fatal(err)
	}
	if differences := generator.Differences(made); 0 < len(made.Problems)+len(differences) {
		t.Errorf("problems %v, differences %v", made.Problems, differences)
	}

	red := newTestGenerator(t, "=== RUN   TestE2eUserStart1\n--- PASS: TestE2eUserStart1 (1.00s)\n=== RUN   TestE2eUserStart1\n--- FAIL: TestE2eUserStart1 (1.00s)\n", nil)
	red.Folder = generator.Folder
	makeAndWrite(t, red)
	if index := readMade(t, generator, "README.md"); strings.Contains(index, "first-computer") {
		t.Errorf("a red test's example is in the table:\n%s", index)
	}
	if run := readMade(t, generator, ".cases/START-1.run.json"); run != "" {
		t.Errorf("a red test's run stays:\n%s", run)
	}
	if script := readMade(t, generator, "start/first-computer/run.sh"); script != "" {
		t.Errorf("a red test's script stays:\n%s", script)
	}
}

func TestCheckFindsWhatDiffers(t *testing.T) {
	generator := newTestGenerator(t, greenRound, nil)
	makeAndWrite(t, generator)
	generator.Records, generator.Results = nil, nil
	write := func(name string, text string) {
		t.Helper()
		path := filepath.Join(generator.Folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("start/first-computer/run.sh", "echo by hand\n")
	write("start/gone/README.md", "# Gone\n")
	write("start/first-computer/notes.txt", "what is it")
	generator.Tests["START-2"] = "TestE2eUserStart2"
	made, err := generator.Make()
	if err != nil {
		t.Fatal(err)
	}
	said := errors.Join(append(made.Problems, generator.Differences(made)...)...).Error()
	for _, want := range []string{"start/first-computer/run.sh: other than its case says", "start/gone/README.md: made by no case", "notes.txt: no example makes", "START-2: has no example"} {
		if !strings.Contains(said, want) {
			t.Errorf("%q isn't said:\n%s", want, said)
		}
	}
	write(CasesFolder+"/"+withoutName, `[{"why": "They measure.", "cases": ["START-1", "START-2", "START-3"]}]`)
	if made, err = generator.Make(); err != nil {
		t.Fatal(err)
	}
	said = errors.Join(made.Problems...).Error()
	for want, is := range map[string]bool{"START-2": false, "START-1 has an example": true, "START-3: there is no such case": true} {
		if strings.Contains(said, want) != is {
			t.Errorf("%q is said, want %t:\n%s", want, is, said)
		}
	}
	delete(generator.Tests, "START-1")
	if made, err = generator.Make(); err != nil {
		t.Fatal(err)
	}
	if said := errors.Join(made.Problems...).Error(); !strings.Contains(said, "START-1: there is no such case") {
		t.Errorf("an example with no case passes:\n%s", said)
	}
}

func TestAnExampleThatHoldsASecretIsNotWritten(t *testing.T) {
	generator := newTestGenerator(t, greenRound, nil)
	for _, step := range generator.Records[0].Steps {
		if step.Kind == StepPrinted {
			step.Text += "\nkey ur_sk_0123456789abcdefgh"
		}
	}
	made := makeAndWrite(t, generator)
	if len(made.Problems) == 0 || !strings.Contains(errors.Join(made.Problems...).Error(), "an api key") {
		t.Errorf("problems %v", made.Problems)
	}
	for _, name := range []string{"start/first-computer/README.md", "start/first-computer/run.sh", ".cases/START-1.run.json"} {
		if text := readMade(t, generator, name); text != "" {
			t.Errorf("%s was written:\n%s", name, text)
		}
	}
	// a secret in a command that no step shows is in the run's own file all the same
	generator = newTestGenerator(t, greenRound, nil)
	generator.Records[0].Steps = append(generator.Records[0].Steps, &Step{Kind: StepTyped, Device: "terminal", Text: "ur keys add ur_sk_0123456789abcdefgh"})
	if made := makeAndWrite(t, generator); len(made.Problems) == 0 || readMade(t, generator, ".cases/START-1.run.json") != "" {
		t.Errorf("problems %v", made.Problems)
	}
}

func TestAStoryThatDoesNotFitSaysWhatTheCaseTypes(t *testing.T) {
	generator := newTestGenerator(t, greenRound, func(example *Example) {
		example.Steps[1].Types = []string{"ur devices"}
		example.Gives = "See [[devices_title]] and [[no_such_word]]."
	})
	made, err := generator.Make()
	if err != nil {
		t.Fatal(err)
	}
	said := errors.Join(made.Problems...).Error()
	for _, want := range []string{`step 2: the case doesn't type "ur devices"`, "\tur login --name <your-network>", "phone: devices"} {
		if !strings.Contains(said, want) {
			t.Errorf("%q isn't said:\n%s", want, said)
		}
	}
	generator.Results = nil
	if made, err = generator.Make(); err != nil {
		t.Fatal(err)
	}
	if said := errors.Join(made.Problems...).Error(); !strings.Contains(said, "no such word: no_such_word") {
		t.Errorf("a word the app doesn't have passes:\n%s", said)
	}
}

func TestAStoryWithNoCommandOfItsRunIsNoted(t *testing.T) {
	generator := newTestGenerator(t, greenRound, func(example *Example) {
		example.Script = false
		for _, step := range example.Steps {
			step.Types = nil
		}
	})
	made := makeAndWrite(t, generator)
	if 0 < len(made.Problems) || len(made.Notes) != 1 || !strings.Contains(made.Notes[0], `types 2, such as "ur login`) {
		t.Errorf("problems %v, notes %q", made.Problems, made.Notes)
	}
}

func TestTheBeginningOfACommandIsEnough(t *testing.T) {
	generator := newTestGenerator(t, greenRound, func(example *Example) { example.Steps[0].Types = []string{"ur login …"} })
	if made := makeAndWrite(t, generator); 0 < len(made.Problems) {
		t.Fatal(made.Problems)
	}
	if page := readMade(t, generator, "start/first-computer/README.md"); !strings.Contains(page, "ur login --name <your-network>") {
		t.Errorf("the record's command isn't there:\n%s", page)
	}
	if typedIs("ur log …", "ur login") {
		t.Error("a part of a word is taken for the word")
	}
}

func TestScriptAsksForItsValues(t *testing.T) {
	for command, want := range map[string]string{
		"ur login --name <your-network>":       `ur login --name "${YOUR_NETWORK}"`,
		"ur mail send 'to <your-name> it''s'":  `ur mail send 'to '"${YOUR_NAME}"' it''s'`,
		`ur bash "echo \"<your-name>\""`:       `ur bash "echo \"${YOUR_NAME}\""`,
		`ur bash 'a "b" <your-network-2> \' x`: `ur bash 'a "b" '"${YOUR_NETWORK_2}"' \' x`,
	} {
		if line := scriptLine(command, func(string) {}); line != want {
			t.Errorf("%s\n\tis   %s\n\tnot  %s", command, line, want)
		}
	}
	run := &Run{Steps: []*RunStep{{Commands: []*RunCommand{{Typed: "ur login --name <your-network>"}}}, {}, {Commands: []*RunCommand{{Typed: "ur status"}}}}}
	script, err := renderScript(&Example{Title: "Sign in"}, run)
	want := "#!/bin/sh\n# Sign in. README.md says what each step does.\nset -eu\n\n: \"${YOUR_NETWORK:?set it to your network}\"\n\n# Step 1\nur login --name \"${YOUR_NETWORK}\"\n\n# Step 3\nur status\n"
	if err != nil || script != want {
		t.Errorf("error %v, script:\n%s", err, script)
	}
	run.Steps[2].Commands[0].Typed = "ur devices rm <id>"
	if _, err := renderScript(&Example{}, run); err == nil || !strings.Contains(err.Error(), "step 3 takes <id>") {
		t.Errorf("a value that nobody knows passes: %v", err)
	}
}

func TestDraftIsNoExampleUntilItIsWritten(t *testing.T) {
	generator := newTestGenerator(t, "", nil)
	generator.Tests["START-2"] = "TestE2eUserStart2"
	design := "\n##### START-2. Add a laptop by `ur login`\n\n*P0 · M2*\n\nA person adds\ntheir second device.\n\n**Who:** dana, and a laptop.\n\n1. The laptop signs in\n   and prints it.\n2. The phone, see [START-1](#start-1).\n\n**Holds**\n\n1. No step.\n\n##### START-3. Next\n"
	example, err := generator.Draft(design, "START-2")
	if err != nil {
		t.Fatal(err)
	}
	if example.Folder != "start/add-a-laptop-by-ur-login" || example.Test != "TestE2eUserStart2" || example.Gives != DraftMark+"A person adds their second device." ||
		len(example.Needs) != 1 || len(example.Steps) != 2 || example.Steps[0].Do != DraftMark+"The laptop signs in and prints it." || example.Steps[1].Do != DraftMark+"The phone, see START-1." {
		t.Errorf("the draft is %+v", example)
	}
	if _, err := generator.WriteDraft(example); err != nil {
		t.Fatal(err)
	}
	if _, err := generator.WriteDraft(example); !errors.Is(err, os.ErrExist) {
		t.Errorf("a draft is written over an example: %v", err)
	}
	made, err := generator.Make()
	if err != nil {
		t.Fatal(err)
	}
	if said := errors.Join(made.Problems...).Error(); !strings.Contains(said, "START-2: step 1: still the draft's text") || strings.Contains(said, "has no example") {
		t.Errorf("a draft passes for an example:\n%s", said)
	}
}

func TestTheStackThatIsShownIsTheStorysOrTheHostedOne(t *testing.T) {
	generator := newTestGenerator(t, greenRound, nil)
	hosted := generator.Records[0]
	hosted.Replay = map[string]string{replayVariant: "hosted"}
	store := recordTestRun("dana-0123456789abcdef", "ur serve")
	store.Replay = map[string]string{replayVariant: "store"}
	generator.Records = []*Record{store, hosted}
	folder := t.TempDir()
	for _, record := range generator.Records {
		if err := record.Write(folder); err != nil {
			t.Fatal(err)
		}
	}
	if records, err := ReadRecords(folder); err != nil || len(records) != 2 {
		t.Fatalf("one stack's record replaced the other's: %d, %v", len(records), err)
	}
	if made := makeAndWrite(t, generator); 0 < len(made.Problems) {
		t.Fatal(made.Problems)
	}
	if run, err := ReadRun(generator.Folder, "START-1"); err != nil || run.Variant != "hosted" {
		t.Fatalf("the run is %+v, %v", run, err)
	}
	// the other stack types a command more, and is no difference
	for record, want := range map[*Record]int{store: 0, hosted: 0, recordTestRun("dana-0123456789abcdef", "ur serve"): 1} {
		if differences, err := Check(generator.Folder, record); err != nil || len(differences) != want {
			t.Errorf("stack %q: %v, %v", record.Variant(), differences, err)
		}
	}
	generator.Records = []*Record{store}
	if made := makeAndWrite(t, generator); 0 < len(made.Problems) || !slices.Equal(made.Recorded, []string{"START-1"}) {
		t.Errorf("the only stack isn't taken: %v", made.Problems)
	}
	island := recordTestRun("dana-0123456789abcdef")
	island.Replay = map[string]string{replayVariant: "island"}
	generator.Records = []*Record{island, store}
	if made := makeAndWrite(t, generator); !strings.Contains(errors.Join(made.Problems...).Error(), "variant: say which of island, store") {
		t.Errorf("problems %v", made.Problems)
	}
}

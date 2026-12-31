package caseexample

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The example that the tests hold a run to, written into a folder of examples.
func writeTestExample(t *testing.T, change func(example *Example)) (string, *Example) {
	t.Helper()
	example := &Example{
		Case: "START-1", Test: "TestE2eUserStart1", Folder: "start/first-computer", Title: "Add your first computer", Gives: "Your computer is on your network.",
		Needs: []string{"A computer"}, Undo: "Remove it on the page Devices.",
		Steps: []*ExampleStep{
			{Do: "Sign in.", Types: []string{"ur login --name <your-network>"}},
			{Do: "Look.", Types: []string{"ur status"}, Shows: []*ExampleShow{{Device: "phone", What: "devices"}}},
		},
		Script: true,
	}
	if change != nil {
		change(example)
	}
	examples := t.TempDir()
	encoded, err := json.Marshal(example)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(examples, CasesFolder), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(examples, CasesFolder, example.Case+".json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	return examples, example
}

// What a case's close hears of the person who does what the example says, with name as the network's.
func recordTestRun(name string, also ...string) *Record {
	const home = "/tmp/ur-case-1/home"
	recorder := NewRecorder()
	login := recorder.Typed(home, []string{"ur", "login", "--name", name})
	recorder.Printed(home, login, "\x1b[1mSigned in\x1b[0m to "+name+" at 2026-12-28 19:31:02\r\nKeys are in "+home+"/.ur\r\n")
	recorder.Typed(home, []string{"ur", "hook", "claude"})
	status := recorder.Typed(home, []string{"ur", "status"})
	recorder.Printed(home, status, "on\n")
	for _, command := range also {
		recorder.Typed(home, strings.Fields(command))
	}
	recorder.Shown("phone", "devices", "laptop, 100.86.55.129, 01a2be10-63e0-8cab-8f36-0f85cc271452")
	recorder.Says("phone", "devices", []string{"laptop"})
	record := recorder.Record()
	record.Case, record.Test, record.Passed = "START-1", "TestE2eUserStart1", true
	return record
}

func TestRecordHasWhatWasTypedPrintedAndShownInOrder(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "records")
	record := recordTestRun("dana791cdce212e9")
	if err := record.Write(directory); err != nil {
		t.Fatal(err)
	}
	records, err := ReadRecords(directory)
	if err != nil || len(records) != 1 {
		t.Fatalf("read %d records: %v", len(records), err)
	}
	kinds := []StepKind{}
	for _, step := range records[0].Steps {
		kinds = append(kinds, step.Kind)
	}
	if want := []StepKind{StepTyped, StepPrinted, StepTyped, StepTyped, StepPrinted, StepShown, StepSays}; !slices.Equal(kinds, want) {
		t.Errorf("the record has %v, want %v", kinds, want)
	}
	if printed := records[0].Steps[1]; printed.Of != 1 || strings.Contains(printed.Text, "/tmp/") {
		t.Errorf("the first command printed %+v", printed)
	}
	if left, err := os.ReadDir(directory); err != nil || len(left) != 1 {
		t.Errorf("the directory holds %d files: %v", len(left), err)
	}
}

func TestRecordCutsWhatIsPastItsBounds(t *testing.T) {
	recorder := NewRecorder()
	recorder.Shown("phone", "a long page", strings.Repeat("é", recordTextByteCount))
	step := recorder.Record().Steps[0]
	if len(step.Text) != recordTextByteCount || step.CutByteCount != recordTextByteCount || !strings.HasSuffix(step.Text, "é") {
		t.Errorf("kept %d bytes and cut %d", len(step.Text), step.CutByteCount)
	}
	for range 2 * recordRecordByteCount / recordTextByteCount {
		recorder.Shown("phone", "a long page", strings.Repeat("a", recordTextByteCount))
	}
	if record := recorder.Record(); record.CutStepCount == 0 || len(record.Steps)+record.CutStepCount != 1+2*recordRecordByteCount/recordTextByteCount {
		t.Errorf("kept %d steps and cut %d", len(record.Steps), record.CutStepCount)
	}
}

// Two runs of one case come to the same example, whatever their ids, addresses, times and names were.
func TestRunIsTheSameInEveryRun(t *testing.T) {
	_, example := writeTestExample(t, nil)
	first, missing := example.RunOf(recordTestRun("dana791cdce212e9"))
	if 0 < len(missing) {
		t.Fatal(missing)
	}
	second, _ := example.RunOf(recordTestRun("dana0a1b2c3d4e5f"))
	firstJson, _ := json.Marshal(first)
	secondJson, _ := json.Marshal(second)
	if string(firstJson) != string(secondJson) {
		t.Errorf("one run is %s\nand another %s", firstJson, secondJson)
	}
	if printed := first.Steps[0].Commands[0].Printed; printed != "Signed in to <your-network> at <time>\nKeys are in ~/.ur" {
		t.Errorf("the example shows %q", printed)
	}
	if want := []string{"ur login --name <your-network>", "ur status"}; !slices.Equal(first.Commands, want) {
		t.Errorf("the case types %q, want %q", first.Commands, want)
	}
}

func TestWordsAreSteady(t *testing.T) {
	example := &Example{Placeholders: []*Placeholder{{Pattern: `\bacme\b`, Is: "<your-team>"}, {Pattern: `ur://[^/ ]+/([^ ]+)`, Is: "<your-repo>"}}}
	for text, want := range map[string]string{
		"id 01a2be10-63e0-8cab-8f36-0f85cc271452":                                                    "id <id>",
		"short 01a2be10 of acme":                                                                     "short <short-id> of <your-team>",
		"saved /tmp/ur-1/home/notes/report.txt.":                                                     "saved <folder>/report.txt.",
		"mail sam@home1.example":                                                                     "mail <name>@<your-domain>",
		"https://api.store-five.example:10443/x":                                                     "https://<your-domain>/x",
		"at 2026-12-28T19:31:02Z, due 2026-12-29 and 07:30":                                          "at <time>, due <date> and <time>",
		"100.86.55.129/32 and fd00:1:2::7":                                                           "<address>/32 and <address>",
		"Enter code ABCD-1234":                                                                       "Enter code <code>",
		"clone ur://acme/notes notes":                                                                "clone ur://<your-team>/<your-repo> notes",
		"dana:share/abcdefghijklmnopqrstuvwxyz#AZaz09_-x ok":                                         "<share-link> ok",
		"share rm abcdefghijklmnopqrstuvwxy7":                                                        "share rm <token>",
		"commit " + strings.Repeat("abcdefghijklm", 4):                                               "commit <your-text>",
		"12345 23456 34567 45678\n56789 67890 78901 89012":                                           "<safety-number>",
		"downloading 10%\rdownloading 100%\r\ndone":                                                  "downloading 100%\ndone",
		"-o /work/run-1/002/rehearsal.agentx":                                                        "-o <folder>/rehearsal.agentx",
		"Compute Ultra renews on Jan 20, 2027 (January 2)":                                           "Compute Ultra renews on <date> (January 2)",
		"git-remote-ur: the committer is unknown: daemon rpc -32601: method not found\nTo ur://shop": "To ur://shop",
		"weights 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=":                                       "weights <hash>",
		"/authorize?state=a4kee8pq0Zt5vNw1&scope=notes":                                              "/authorize?state=<token>&scope=notes",
		"dana-notes on sam-laptop, and dana-flaky-test-2":                                            "<your-agent> on <your-laptop>, and <your-agent>",
		// words that a rule must leave alone
		"3 of 12 files, 40 MB, version 2026.12.22, ur.io/app": "3 of 12 files, 40 MB, version 2026.12.22, ur.io/app",
		"the banana-laptop, ana and a same-model list":        "the banana-laptop, ana and a same-model list",
		"Claude Code: a decade of code":                       "Claude Code: a decade of code",
	} {
		if words := example.Words(text); words != want {
			t.Errorf("%q becomes %q, want %q", text, words, want)
		}
	}
}

// Each kind of secret, planted, is refused, and the words of a real example aren't.
func TestRefusesWhatNoExampleMayHold(t *testing.T) {
	words := strings.Fields("abandon ability able about above absent absorb abstract absurd abuse access accident")
	for name, text := range map[string]string{
		"a sign-in token":            "Bearer eyJhbGciOiJIUzI1NiJ9.e30.x",
		"a private key":              "-----BEGIN EC PRIVATE KEY-----",
		"an api key":                 "key ur_sk_0123456789abcdefgh",
		"a password in an address":   "https://dana:hunter2@example.com/",
		"a folder of the test's":     "kept in /mnt/disk/run",
		"a host of the test's own":   "sent to mx.internal",
		"an address":                 "from 10.1.2.3",
		"an id":                      "of 01a2be10-63e0-8cab-8f36-0f85cc271452",
		"text of the test's own":     "the canary text",
		"a key or a token":           "TOKEN MZXW6YTBOI2GK3TBNVSXG43BM5SQ",
		"the test's machine":         "on Builder-Seven",
		"a recovery code":            "write down 1. abandon 2. ability 3. able 4. about 5. above 6. absent",
		"a recovery code: \"abandon": strings.Join(words, " "),
	} {
		findings := refused(text, []string{"builder-seven"}, words)
		if !slices.ContainsFunc(findings, func(finding string) bool { return strings.HasPrefix(finding, name) }) {
			t.Errorf("%q passes for %s: %q", text, name, findings)
		}
	}
	for _, text := range []string{
		"set CLAUDE_CODE_ENABLE_TELEMETRY=1 and OTEL_EXPORTER_OTLP_ENDPOINT", "--month-nano-usd=10000000000", "local-gemma-4-26b-a4b-off+mentor", "/money/budget-notes-2026-06",
		"about above absent absorb abstract absurd",
	} {
		if findings := refused(text, nil, words); 0 < len(findings) {
			t.Errorf("%q is refused: %q", text, findings)
		}
	}
	if findings := refused("Signed in to <your-network> at <time>. About 3 GB are able to go. See ur.io/docs or https://example.com/docs.", []string{"builder-seven"}, words); 0 < len(findings) {
		t.Errorf("an example's own words are refused: %q", findings)
	}
}

func TestCheckHoldsACaseToItsExample(t *testing.T) {
	examples, example := writeTestExample(t, nil)
	run, _ := example.RunOf(recordTestRun("dana791cdce212e9"))
	encoded, err := json.Marshal(run)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runPath(examples, "START-1"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	check := func(record *Record, want ...string) {
		t.Helper()
		differences, err := Check(examples, record)
		if err != nil {
			t.Fatal(err)
		}
		if len(differences) != len(want) {
			t.Fatalf("differs in %q, want %q", differences, want)
		}
		for index, difference := range differences {
			if !strings.Contains(difference, want[index]) {
				t.Errorf("differs in %q, want %q", difference, want[index])
			}
		}
	}
	check(recordTestRun("dana0a1b2c3d4e5f"))
	check(recordTestRun("dana0a1b2c3d4e5f", "ur devices"), `types "ur devices"`)
	other := recordTestRun("dana0a1b2c3d4e5f")
	other.Steps[3].Text = "ur state"
	other.Steps[5].What = "computers"
	check(other, `step 2: the case doesn't type "ur status"`, `step 2: phone never shows "devices"`, `types "ur state"`, `no longer types "ur status"`)
	// another test of the case, and a case with no example, are held to nothing
	other.Test = "TestE2eUserStart1Offline"
	check(other)
	other.Case = "START-2"
	check(other)
	if _, err := Check(t.TempDir(), other); err == nil {
		t.Error("a folder that holds no examples passes")
	}
}

// A test's sellers have real names and made-up prices.
func TestNoPageNamesASellerThatIsNotOpen(t *testing.T) {
	recorder := NewRecorder()
	recorder.Printed("/tmp/ur-case-1/home", recorder.Typed("/tmp/ur-case-1/home", []string{"ur", "compute", "providers", "stop", "saygm"}),
		"SayGM (saygm)  stopped  1 overruns, $1.95 past budget\nEngy (engy)  in use, serves engy-harbor-test-off\nCathedral  in use\n")
	example := &Example{Case: "OVR-4", Title: "Stop a provider", Gives: "It stops.", Undo: "Nothing.", Steps: []*ExampleStep{{Do: "Stop it.", Types: []string{"ur compute providers stop …"}}}}
	run, missing := example.RunOf(recorder.Record())
	if 0 < len(missing) {
		t.Fatal(missing)
	}
	const want = "<provider> (<provider>)  stopped  1 overruns, $1.95 past budget\n<other-provider> (<other-provider>)  in use, serves <model>\nCathedral  in use"
	if command := run.Steps[0].Commands[0]; command.Typed != "ur compute providers stop <provider>" || command.Printed != want {
		t.Errorf("%q printed %q", command.Typed, command.Printed)
	}
	if findings := refused("Keep using SayGM?", nil, nil); len(findings) != 1 {
		t.Errorf("a seller's name passes: %q", findings)
	}
	files, err := Render(example, run, nil, &Rules{})
	if err != nil || !strings.Contains(files[readmeName], "Prices and amounts in the output are that run's") {
		t.Errorf("%v: the page passes a test's price as one of ours:\n%s", err, files[readmeName])
	}
}

func TestTypesFindTheirCommand(t *testing.T) {
	for _, each := range []struct {
		typed, command string
		is             bool
	}{
		{"ur status", "ur status", true},
		{"ur status", "ur status --json", false},
		{"ur harness …", "ur harness --agent=notes", true},
		{"ur harness …", "ur harness", true},
		{"ur harness …", "ur harnesses", false},
		{"ur program export … --goal=…", "ur program export <id> -o <folder>/a.agentx '--goal=Keep the reader'", true},
		{"ur program export … --goal=…", "ur program export <id>", false},
		{"ur harness deadline … extend 15m", "ur harness deadline dana-notes extend 15m", true},
		{"ur harness deadline … extend 15m", "ur harness deadline dana-notes extend 15m --yes", false},
		{"ur harness deadline … extend 15m", "ur harness deadline extend 15m", false},
		{"git push …", "git -C ~/clone push origin main", true},
		{"git push …", "git -C '~/my clone' push origin main", true},
		{"git push …", "git -C ~/clone pull", false},
	} {
		if is := typedIs(each.typed, each.command); is != each.is {
			t.Errorf("%q names %q: %t", each.typed, each.command, is)
		}
	}
}

// A case often types a command first where it is refused, or as a program does.
func TestRunTakesTheCommandThatIsMeant(t *testing.T) {
	const home = "/tmp/ur-case-1/home"
	recorder := NewRecorder()
	type_ := func(printed string, args ...string) { recorder.Printed(home, recorder.Typed(home, args), printed) }
	type_("ur approve: this needs a terminal: open /dev/tty\n", "ur", "approve", "one")
	type_("Approve it? [y/N] y\napproved\n", "ur", "approve", "one")
	type_("ur run: no_such_offer\n", "ur", "run", "--model=big", "fix the test")
	type_("run 01a2be10-63e0-8cab-8f36-0f85cc271452 finished\n", "ur", "run", "--model=big", "fix the test")
	type_(`{"offers":[]}`, "ur", "models", "--json")
	type_("text\n", "ur", "models", "set", "--default=engy-harbor-test-off", "--network=k7d2mq9x4w")
	type_("the canary text\n", "ur", "notes")
	type_(strings.Repeat("a row\n", 25)+"the row that counts\n"+strings.Repeat("a row\n", 25)+"the end\n", "ur", "log")
	recorder.Shown("debian", "ur update to a bad release", "ur 2026.4.3-1 is out\n")
	recorder.Says("debian", "ur update to a bad release", []string{"is out"})
	record := recorder.Record()

	example := &Example{Steps: []*ExampleStep{
		{Types: []string{"ur approve …", "ur run …"}, Prints: []string{"", "<id> finished"}},
		{Types: []string{"ur models", "ur models set …"}},
		{Types: []string{"ur notes", "ur log"}},
		{Types: []string{"ur update"}, Outputs: []string{"debian: ur update to a bad release"}},
	}}
	run, missing := example.RunOf(record)
	if 0 < len(missing) {
		t.Fatal(missing)
	}
	for _, each := range []struct {
		step, command  int
		typed, printed string
	}{
		{0, 0, "ur approve one", "Approve it? [y/N] y\napproved"},
		{0, 1, "ur run --model=big 'fix the test'", "run <id> finished"},
		{1, 0, "ur models", ""},
		{1, 1, "ur models set --default=<model> --network=<your-network>", "text"},
		{2, 0, "ur notes", ""},
		{3, 0, "ur update", "ur 2026.4.3-1 is out"},
	} {
		if command := run.Steps[each.step].Commands[each.command]; command.Typed != each.typed || command.Printed != each.printed {
			t.Errorf("step %d shows %q with %q, want %q with %q", each.step+1, command.Typed, command.Printed, each.typed, each.printed)
		}
	}
	long := strings.Split(run.Steps[2].Commands[1].Printed, "\n")
	if len(long) != shownLineCount+1 || long[shownLineCount-shownEndLineCount] != typedAny || long[len(long)-1] != "the end" {
		t.Errorf("a long output is shown as %d lines: %q", len(long), long)
	}
	if text := example.shownText(strings.Repeat("a row\n", 25)+"the row that counts\n"+strings.Repeat("a row\n", 25), "that counts"); !strings.Contains(text, "…\nthe row that counts\n…") {
		t.Errorf("what the case requires is cut away: %q", text)
	}

	// what a page leaves out isn't in the run either, which is published beside it
	example.Steps[0].Quiet = true
	if run, _ = example.RunOf(record); strings.Contains(run.text(), "approved") {
		t.Errorf("a quiet step's output is kept: %s", run.text())
	}
	example.Steps[0].Prints = []string{"", "stopped"}
	if _, missing = example.RunOf(record); len(missing) != 1 || !strings.Contains(missing[0], `with an answer that has "stopped"`) {
		t.Errorf("a run that never was is found: %q", missing)
	}
	example.Steps[3].Outputs = []string{"debian: ur status"}
	if err := example.check(); err == nil || !strings.Contains(err.Error(), `"debian: ur status" isn't named for its command`) {
		t.Errorf("another command's screen passes: %v", err)
	}
}

func TestExampleSaysAllThatIsWrongWithIt(t *testing.T) {
	examples, _ := writeTestExample(t, func(example *Example) {
		example.Folder, example.Gives, example.Needs, example.Broke = "Start", "", nil, "The laptop dies"
	})
	_, err := ReadExample(examples, "START-1")
	for _, want := range []string{"folder:", "gives:", "needs:", "script:"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("no word of %s in %v", want, err)
		}
	}
	path := filepath.Join(examples, CasesFolder, "START-1.json")
	if err := os.WriteFile(path, []byte(`{"case":"START-1","tittle":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadExample(examples, "START-1"); err == nil || !strings.Contains(err.Error(), "tittle") {
		t.Errorf("a misspelt field passes: %v", err)
	}
}

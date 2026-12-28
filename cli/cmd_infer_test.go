package cli

// ur infer (cmd_infer.go; INFER-M11-08): the answer streamed as terminal text, a call the daemon did not record said
// so, and a model labeled none whose disclosure waits: its whole text on /dev/tty, the person's answer taken through
// CTRUST's acknowledgment and the prompt asked again, or disclosure_required without a terminal; a file's text sent after
// the prompt, refused before it is sent where it can't be, and kept out of every error; on stand-ins of the daemon's
// methods.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A stand-in of CTRUST's texts and acknowledgment: one text, and the acknowledgments taken.
type testUrInferDisclosures struct {
	stateLock sync.Mutex
	acked     []string
}

func (self *testUrInferDisclosures) Line(ctx context.Context, id string) (string, error) {
	return "the line of " + id, nil
}

func (self *testUrInferDisclosures) Text(ctx context.Context, id string, version uint32) (string, error) {
	return "What could be exposed: " + id + " reads every request.", nil
}

func (self *testUrInferDisclosures) Ack(ctx context.Context, id string, version uint32) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.acked = append(self.acked, id)
	return nil
}

// The stand-in's disclosure entry in place of CTRUST's until the test ends.
func testUrInferDisclosureEntry(t *testing.T, disclosures *testUrInferDisclosures) {
	t.Helper()
	entry := urHarnessDisclosureEntry
	t.Cleanup(func() { urHarnessDisclosureEntry = entry })
	urHarnessDisclosureEntry = func(cli *urCli, network string) (sidecar.HarnessDisclosureTexts, sidecar.HarnessDisclosureAcker) {
		return disclosures, disclosures
	}
}

// infer.run's text events, as the router streams them.
func testUrInferText(texts ...string) []any {
	events := []any{&sidecar.InferEvent{Kind: sidecar.InferEventStart}}
	for _, text := range texts {
		events = append(events, &sidecar.InferEvent{Kind: sidecar.InferEventText, Text: text})
	}
	return append(events, &sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: &sidecar.InferUsage{InputTokens: 4, OutputTokens: 2}})
}

// The answer streams as terminal text, a control character dropped, and the prompt reaches infer.run whole.
func TestUrInferStreams(t *testing.T) {
	stand := &testUrModelsStand{
		replies:       map[string][]any{sidecar.DaemonMethodInferRun: {&sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Model: "local-gemma-4-e4b-off", Recorded: true}}},
		notifications: map[string][][]any{sidecar.DaemonMethodInferRun: {testUrInferText("Hello", ", \x1b[2Jworld")}},
	}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=local-gemma-4-e4b", "say hello"}); code != urExitOk {
		t.Fatalf("ur infer: %d %s", code, output.stderr)
	}
	if printed := output.stdout.String(); printed != "Hello, [2Jworld\n" {
		t.Errorf("ur infer printed %q", printed)
	}
	_, _, params := stand.recorded()
	run := &sidecar.DaemonInferRunParams{}
	if err := json.Unmarshal(params[0], run); err != nil || run.Model != "local-gemma-4-e4b" || run.Prompt != "say hello" {
		t.Errorf("infer.run had %s", params[0])
	}
}

// What no check shows of the machine that answered is said on stderr after the answer, whether the answer came whole or
// ended in a failure; stdout holds the answer alone.
func TestUrInferSaysWhatNoCheckShows(t *testing.T) {
	note := sidecar.AttestGpuNote{Key: sidecar.AttestGpuNoteKeyPlacement, Provider: "Chutes", Text: "We can’t prove where the GPU is."}
	for name, test := range map[string]struct {
		notes   []sidecar.AttestGpuNote
		failure *sidecar.InferError
		stderr  string
		exit    int
	}{
		"a machine with nothing left open":  {exit: urExitOk},
		"a GPU only its seller vouches for": {notes: []sidecar.AttestGpuNote{note}, stderr: "ur: We can’t prove where the GPU is.\n", exit: urExitOk},
		"the same after half an answer": {notes: []sidecar.AttestGpuNote{note}, failure: &sidecar.InferError{Code: sidecar.InferErrorRequestRefused, Message: "it stopped"},
			stderr: "ur: We can’t prove where the GPU is.\n", exit: urExitFailed},
	} {
		stand := &testUrModelsStand{
			replies: map[string][]any{sidecar.DaemonMethodInferRun: {&sidecar.DaemonInferRunReply{
				RunId: sidecar.NewId(), Model: "chutes-testmodel-off", Recorded: true, GpuNotes: test.notes, Error: test.failure}}},
			notifications: map[string][][]any{sidecar.DaemonMethodInferRun: {testUrInferText("filed")}},
		}
		cli, output, _ := testUrModelsCli(t, stand)
		code := cli.main(context.Background(), []string{"ur", "infer", "--model=chutes-testmodel-off", "hello"})
		if printed := output.stdout.String(); code != test.exit || !strings.HasPrefix(printed, "filed") || strings.Contains(printed, "GPU") {
			t.Errorf("%s: exit %d, stdout %q", name, code, printed)
		}
		if said := output.stderr.String(); !strings.HasPrefix(said, test.stderr) || strings.Contains(said, "GPU") != (test.stderr != "") {
			t.Errorf("%s: stderr %q, wanted %q first", name, said, test.stderr)
		}
	}
}

// A call the daemon ran but did not record says so on stderr; the daemon's record of a call is infer.run's own,
// held in the root's TestDaemonInferRunRecordsModelCall.
func TestUrInferRecordsModelCall(t *testing.T) {
	stand := &testUrModelsStand{
		replies: map[string][]any{sidecar.DaemonMethodInferRun: {
			&sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Model: "local-gemma-4-e4b-off", Recorded: true},
			&sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Model: "local-gemma-4-e4b-off", RecordError: "the record is locked"},
		}},
		notifications: map[string][][]any{sidecar.DaemonMethodInferRun: {testUrInferText("one"), testUrInferText("two")}},
	}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=local-gemma-4-e4b-off", "hello"}); code != urExitOk ||
		strings.Contains(output.stderr.String(), "not recorded") {
		t.Fatalf("a recorded call: %d %q", code, output.stderr)
	}
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=local-gemma-4-e4b-off", "hello"}); code != urExitOk ||
		!strings.Contains(output.stderr.String(), "not recorded: the record is locked") {
		t.Errorf("an unrecorded call: %d %q", code, output.stderr)
	}
}

// disclosure_required for a model labeled none.
func testUrInferDisclosureRequired() *sidecar.DaemonInferRunReply {
	return &sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Model: "engy-glm-5.2-high", Error: &sidecar.InferError{
		Code: sidecar.InferErrorDisclosureRequired, Model: "engy-glm-5.2-high", Reason: sidecar.InferDisclosureReasonUnacknowledged,
		Message: "engy-glm-5.2-high's provider runs outside any TEE", DisclosureId: "inference:engy", DisclosureVersion: 2,
	}}
}

// Before a first call to a model labeled none, the disclosure's whole text prints on /dev/tty and "I understand" is
// taken through CTRUST's acknowledgment, then the prompt is asked again; without a terminal, or declined, the command
// answers disclosure_required, asking once.
func TestUrInferAsksOnTtyForNone(t *testing.T) {
	disclosures := &testUrInferDisclosures{}
	testUrInferDisclosureEntry(t, disclosures)
	stand := &testUrModelsStand{
		replies: map[string][]any{sidecar.DaemonMethodInferRun: {testUrInferDisclosureRequired(),
			&sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Model: "engy-glm-5.2-high", Recorded: true}}},
		notifications: map[string][][]any{sidecar.DaemonMethodInferRun: {nil, testUrInferText("an answer")}},
	}
	cli, output, tty := testUrModelsCli(t, stand, "I understand")
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=engy-glm-5.2-high", "hello"}); code != urExitOk {
		t.Fatalf("an acknowledged call: %d %s", code, output.stderr)
	}
	if !strings.Contains(tty.written.String(), "What could be exposed: inference:engy reads every request.") {
		t.Errorf("the text on /dev/tty: %q", tty.written.String())
	}
	if len(disclosures.acked) != 1 || disclosures.acked[0] != "inference:engy" || output.stdout.String() != "an answer\n" {
		t.Errorf("acked %v, printed %q", disclosures.acked, output.stdout)
	}

	// no terminal: disclosure_required, asked once
	stand = &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodInferRun: {testUrInferDisclosureRequired()}}}
	cli, output, _ = testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=engy-glm-5.2-high", "hello"}); code == urExitOk {
		t.Fatal("a call waiting for its disclosure succeeded without a terminal")
	}
	if !strings.Contains(output.stderr.String(), "disclosure_required") {
		t.Errorf("without a terminal: %q", output.stderr)
	}
	if calls, _, _ := stand.recorded(); len(calls) != 1 {
		t.Errorf("asked %d times without a terminal", len(calls))
	}

	// declined at the terminal: disclosure_required, nothing acknowledged
	disclosures.acked = nil
	stand = &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodInferRun: {testUrInferDisclosureRequired()}}}
	cli, output, _ = testUrModelsCli(t, stand, "not now")
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=engy-glm-5.2-high", "hello"}); code == urExitOk ||
		len(disclosures.acked) != 0 || !strings.Contains(output.stderr.String(), "disclosure_required") {
		t.Errorf("a declined disclosure: %d %v %q", code, disclosures.acked, output.stderr)
	}
}

// With no disclosure texts in this build, a terminal says so and the call answers disclosure_required.
func TestUrInferWithoutDisclosureTexts(t *testing.T) {
	entry := urHarnessDisclosureEntry
	t.Cleanup(func() { urHarnessDisclosureEntry = entry })
	urHarnessDisclosureEntry = nil
	stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodInferRun: {testUrInferDisclosureRequired()}}}
	cli, output, tty := testUrModelsCli(t, stand, "I understand")
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=engy-glm-5.2-high", "hello"}); code == urExitOk {
		t.Fatal("a call with no disclosure text succeeded")
	}
	if !strings.Contains(tty.written.String(), "does not hold yet") || !strings.Contains(output.stderr.String(), "disclosure_required") {
		t.Errorf("no texts: %q %q", tty.written.String(), output.stderr)
	}
	var refusal *urInferError
	if !errors.As(&urInferError{refusal: testUrInferDisclosureRequired().Error}, &refusal) {
		t.Error("the refusal is no urInferError")
	}
}

// A standard input that a command must leave alone.
type testUrUnreadInput struct {
	t *testing.T
}

func (self *testUrUnreadInput) Read(data []byte) (int, error) {
	self.t.Error("ur read its standard input")
	return 0, io.EOF
}

// The text of --file, or of standard input for "-", follows the prompt after an empty line; standard input is read for
// "-" alone.
func TestUrInferTakesAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "complaints.txt")
	if err := os.WriteFile(path, []byte("The lamp broke.\nAgain.\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		name   string
		args   []string
		stdin  io.Reader
		prompt string
	}{
		{name: "a file", args: []string{"--file=" + path, "Sort these"}, stdin: &testUrUnreadInput{t: t}, prompt: "Sort these\n\nThe lamp broke.\nAgain.\n"},
		{name: "standard input", args: []string{"--file=-", "Sort these"}, stdin: strings.NewReader("No answer.\n"), prompt: "Sort these\n\nNo answer.\n"},
		{name: "neither", args: []string{"Sort these"}, stdin: &testUrUnreadInput{t: t}, prompt: "Sort these"},
	} {
		stand := &testUrModelsStand{
			replies:       map[string][]any{sidecar.DaemonMethodInferRun: {&sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Model: "local-gemma-4-e4b-off", Recorded: true}}},
			notifications: map[string][][]any{sidecar.DaemonMethodInferRun: {testUrInferText("sorted")}},
		}
		cli, output, _ := testUrModelsCli(t, stand)
		cli.stdin = fixture.stdin
		if code := cli.main(context.Background(), append([]string{"ur", "infer", "--model=local-gemma-4-e4b"}, fixture.args...)); code != urExitOk || output.stdout.String() != "sorted\n" {
			t.Fatalf("%s: %d %q %s", fixture.name, code, output.stdout, output.stderr)
		}
		_, _, params := stand.recorded()
		run := &sidecar.DaemonInferRunParams{}
		if err := json.Unmarshal(params[0], run); err != nil || run.Prompt != fixture.prompt {
			t.Errorf("%s: infer.run had %s, %v", fixture.name, params[0], err)
		}
	}
}

// A file that isn't there, holds no text, isn't UTF-8 or doesn't fit one request is refused before anything is sent, and
// the longest that fits is sent whole.
func TestUrInferRefusesAFileBeforeSending(t *testing.T) {
	requestByteCount := int(sidecar.DefaultSidecarSettings().LocalSettings.RequestByteCount)
	empty, err := json.Marshal(&sidecar.DaemonInferRunParams{Model: "local-gemma-4-e4b", Prompt: "Sort these\n\n"})
	if err != nil {
		t.Fatal(err)
	}
	longest := requestByteCount - urInferEnvelopeByteCount - len(empty)
	directory := t.TempDir()
	for _, fixture := range []struct {
		name  string
		text  string
		fails string
	}{
		{name: "longest", text: strings.Repeat("x", longest)},
		{name: "longer", text: strings.Repeat("x", longest+1), fails: errUrInferTextLong.Error()},
		{name: "longer than a request", text: strings.Repeat("x", requestByteCount+1), fails: errUrInferTextLong.Error()},
		// each takes two bytes in the request
		{name: "longer once encoded", text: strings.Repeat("\"", longest/2+1), fails: errUrInferTextLong.Error()},
		{name: "blank", text: " \n\t\n", fails: errUrInferNoText.Error()},
		{name: "not UTF-8", text: "lamp \xff\xfe", fails: errUrTextNotUtf8.Error()},
	} {
		path := filepath.Join(directory, "text")
		if err := os.WriteFile(path, []byte(fixture.text), 0600); err != nil {
			t.Fatal(err)
		}
		stand := &testUrModelsStand{replies: map[string][]any{sidecar.DaemonMethodInferRun: {&sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Recorded: true}}}}
		cli, output, _ := testUrModelsCli(t, stand)
		code := cli.main(context.Background(), []string{"ur", "infer", "--model=local-gemma-4-e4b", "--file=" + path, "Sort these"})
		calls, _, _ := stand.recorded()
		if fixture.fails == "" {
			if code != urExitOk || len(calls) != 1 {
				t.Errorf("%s: %d, %d calls, %s", fixture.name, code, len(calls), output.stderr)
			}
		} else if code != urExitFailed || len(calls) != 0 || !strings.Contains(output.stderr.String(), fixture.fails) || strings.Contains(output.stderr.String(), "lamp") {
			t.Errorf("%s: %d, %d calls, %q", fixture.name, code, len(calls), output.stderr)
		}
	}
	stand := &testUrModelsStand{}
	cli, output, _ := testUrModelsCli(t, stand)
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=local-gemma-4-e4b", "--file=" + filepath.Join(directory, "none"), "Sort these"}); code != urExitFailed {
		t.Errorf("no file: %d %q", code, output.stderr)
	}
	if code := cli.main(context.Background(), []string{"ur", "infer", "--model=local-gemma-4-e4b", "--file=", "Sort these"}); code != urExitFailed {
		t.Errorf("no name: %d %q", code, output.stderr)
	}
	if calls, _, _ := stand.recorded(); len(calls) != 0 {
		t.Errorf("%d calls without a file", len(calls))
	}
}

// What an engine or a provider wrote may quote a file's text, so with --file ur prints the code and words of its own; a
// refusal by the router, which had no text yet, prints as it does without --file. The part of an answer that came before a
// failure stays on stdout, and ur exits 1.
func TestUrInferKeepsAFilesTextOutOfItsErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "complaints.txt")
	if err := os.WriteFile(path, []byte("The lamp broke."), 0600); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		code    sidecar.InferErrorCode
		message string
		// what stderr says with the file
		says string
	}{
		{code: sidecar.InferErrorEngineFailed, message: "bad token near: The lamp broke.", says: "engine_failed: the model gave no whole answer"},
		{code: sidecar.InferErrorContextLength, message: "too long: The lamp broke.", says: "context_length: the text is too long for this model"},
		{code: sidecar.InferErrorRequestRefused, message: "refused: The lamp broke.", says: "request_refused: the model gave no whole answer"},
		{code: sidecar.InferErrorModelRefused, message: "no local model here", says: "model_refused: no local model here"},
	} {
		for _, args := range [][]string{{"--file=" + path, "Sort these"}, {"Sort these"}} {
			stand := &testUrModelsStand{
				replies: map[string][]any{sidecar.DaemonMethodInferRun: {&sidecar.DaemonInferRunReply{RunId: sidecar.NewId(), Model: "local-gemma-4-e4b-off",
					Error: &sidecar.InferError{Code: fixture.code, Model: "local-gemma-4-e4b-off", Message: fixture.message}}}},
				notifications: map[string][][]any{sidecar.DaemonMethodInferRun: {testUrInferText("half")}},
			}
			cli, output, _ := testUrModelsCli(t, stand)
			code := cli.main(context.Background(), append([]string{"ur", "infer", "--model=local-gemma-4-e4b"}, args...))
			says := fixture.says
			if len(args) == 1 {
				says = string(fixture.code) + ": " + fixture.message
			}
			if code != urExitFailed || output.stdout.String() != "half\n" || !strings.Contains(output.stderr.String(), says) ||
				len(args) == 2 && strings.Contains(output.stderr.String(), "lamp") {
				t.Errorf("%s %v: %d %q %q", fixture.code, args, code, output.stdout, output.stderr)
			}
		}
	}
}

// ur infer --help says what becomes of the file's text.
func TestUrInferHelpNamesTheFile(t *testing.T) {
	cli, stdout, _ := newTestUrCli("")
	if code := cli.main(context.Background(), []string{"ur", "infer", "--help"}); code != urExitOk ||
		!strings.Contains(stdout.String(), "[--file=<path>]") || !strings.Contains(stdout.String(), "the prompt, then the file's text, as one message") {
		t.Errorf("the help: %d %q", code, stdout)
	}
}

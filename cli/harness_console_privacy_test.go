// CN10 and CN11 exercise a real decoder and viewport. No private
// keyboard bytes enter a draft intent, a rendered row or the scrollback.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A preview followed by a separate confirmation. Read the transcript
// back at several widths from the retained buffer, including Page Up.
func TestUrHarnessConsoleRedactHistory(t *testing.T) {
	value := "synthetic violet"
	calls := make(chan string, 2)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []string{sidecar.RedactionsDaemonMethodPreview, sidecar.RedactionsDaemonMethodRedact} {
			confirm := method == sidecar.RedactionsDaemonMethodRedact
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var params sidecar.RedactionsValueParams
				if json.Unmarshal(call.Params, &params) != nil || string(params.Value) != value || call.Confirmed != confirm {
					return nil, errors.New("incorrect submission")
				}
				calls <- method
				if confirm {
					return &sidecar.RedactionDecided{HistoryRewritePending: true}, nil
				}
				return &sidecar.RedactionPreview{Length: len(value), PlacesCounted: true, PlaceCount: 3, RunCount: 1, Places: []sidecar.RedactionPlace{{EntryId: sidecar.NewId(), Kind: "test_session", AtMs: 1}}}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	input := newTestUrHarnessConsoleInput("", 0, 256)
	input.view.privacy = &urHarnessConsolePrivacy{ctx: t.Context(), cli: cli}
	input.feed("/redact\r" + value)
	input.checkIntents(t)
	size := urHarnessConsoleSize{columns: 96, rows: 16}
	frame := input.view.frame
	masked := frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
	if strings.Contains(masked, value) || !strings.Contains(masked, "••") || frame.draft != "" {
		t.Fatal("private draft visible")
	}
	held := input.view.lifetime.private.values[0]
	input.feed("\r")
	preview := input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
	if !strings.Contains(preview, "Found in 1 place: 1 run.") || !strings.Contains(preview, "test_session") || len(calls) != 1 || <-calls != sidecar.RedactionsDaemonMethodPreview {
		t.Fatal("confirmation before preview")
	}
	if !strings.HasSuffix(input.view.frame.privateText, urRedactionCommits) {
		t.Fatal("the question does not say what commits keep")
	}
	input.feed("\r")
	input.checkIntents(t)
	if len(calls) != 1 || <-calls != sidecar.RedactionsDaemonMethodRedact || !bytes.Equal(held, make([]byte, len(value))) {
		t.Fatal("incorrect decision or input retained")
	}
	if !strings.Contains(input.view.frame.hint, urRedactionCommits) {
		t.Fatal("the result does not say what commits keep")
	}
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 2048)}
	transcript.WriteString("earlier " + value + "\n" + strings.Repeat("later\n", 9) + value)
	if !transcript.applyRedactions(input.view.frame) || bytes.Contains(transcript.data[:cap(transcript.data)], []byte(value)) || !bytes.Contains(transcript.data, []byte("[REDACTED:")) {
		t.Fatal("stale scrollback")
	}
	scrollback := new(urHarnessConsoleScrollback)
	for _, columns := range []int{96, 27, 72} {
		size.columns = columns
		screen := input.view.frame.layoutViewport(size, string(transcript.data), scrollback, -1).screen()
		if strings.Contains(screen, value) || strings.Contains(screen, "\x1b[3J") {
			t.Fatal("stale text or scrollback purge")
		}
	}
}

// The result names each place the value went that no redaction changes, once
// each, and stays until the person closes it. One that never left says so.
func TestUrHarnessConsoleRedactResult(t *testing.T) {
	value := "synthetic ochre"
	sent := sidecar.RedactionCaveat{Sent: sidecar.RedactionSentTo{Kind: sidecar.RedactionSentToModel, Provider: "Example Models", Model: "demo-large", Label: "none", AtMs: 1}, Rotate: true}
	decided := &sidecar.RedactionDecided{HistoryRewritePending: true}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []string{sidecar.RedactionsDaemonMethodPreview, sidecar.RedactionsDaemonMethodRedact} {
			confirm := method == sidecar.RedactionsDaemonMethodRedact
			if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Confirm: confirm, Handler: func(context.Context, *sidecar.DaemonCall) (any, error) {
				if confirm {
					return decided, nil
				}
				return &sidecar.RedactionPreview{Length: len(value), PlacesCounted: true, NeverLeft: decided.NeverLeft}, nil
			}}); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	size := urHarnessConsoleSize{columns: 110, rows: 20}
	redact := func() (*testUrHarnessConsoleInput, string) {
		input := newTestUrHarnessConsoleInput("", 0, 256)
		input.view.privacy = &urHarnessConsolePrivacy{ctx: t.Context(), cli: cli}
		input.feed("/redact\r" + value + "\r")
		held := input.view.lifetime.private.values[0]
		// the preview is confirmed once it has been shown
		input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0)
		input.feed("\r")
		if !bytes.Equal(held, make([]byte, len(value))) {
			t.Fatal("the redacted value was retained")
		}
		return input, input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
	}

	decided.Caveats = []sidecar.RedactionCaveat{sent, sent}
	decided.Exports = []sidecar.RedactionExport{{DisclosureId: sidecar.NewId(), AtMs: 1}}
	decided.FileRepositories = []string{"ur://acme/ops"}
	input, shown := redact()
	for _, line := range []string{"Redacted on this device.", `Sent to "Example Models" "demo-large" (no TEE)`, "The export recorded on", "ur://acme/ops", "Enter Close"} {
		if strings.Count(shown, line) != 1 {
			t.Fatalf("the result shows %q %d times:\n%s", line, strings.Count(shown, line), shown)
		}
	}
	input.checkIntents(t)
	input.feed("ignored\x1b[B\r")
	if input.view.lifetime.private != nil || input.view.frame.privateText != "" || input.view.frame.draft != "" || input.view.frame.hint != "Redacted on this device." {
		t.Fatalf("closing the result left %+v", input.view.frame)
	}
	input.checkIntents(t)

	decided.Caveats, decided.Exports, decided.FileRepositories, decided.NeverLeft = nil, nil, nil, true
	if input, _ := redact(); input.view.lifetime.private != nil || !strings.Contains(input.view.frame.hint, urRedactionNeverLeft) {
		t.Fatalf("a value that never left reads %q", input.view.frame.hint)
	}
}

// An Enter that comes before the result has been shown, as one typed while the
// daemon rewrote the history, or on a page before the last leaves it standing.
// Escape closes it at once.
func TestUrHarnessConsoleRedactResultStandsUntilItIsRead(t *testing.T) {
	line := "Sent to \"Example Models\" and kept there."
	result := func() *testUrHarnessConsoleInput {
		input := newTestUrHarnessConsoleInput("", 0, 256)
		input.view.privacy = &urHarnessConsolePrivacy{ctx: t.Context()}
		input.view.lifetime.private = &urHarnessPrivateEdit{values: [][]byte{nil}, done: "Redacted on this device.",
			result: strings.Repeat(line+"\n", 24) + "The last place."}
		input.view.paintPrivate()
		return input
	}
	size := urHarnessConsoleSize{columns: 80, rows: 14}
	input := result()
	pageCount := 0
	for ; input.view.lifetime.private != nil && pageCount < 24; pageCount += 1 {
		input.feed("\r")
		if input.view.lifetime.private == nil {
			t.Fatalf("Enter closed the result before page %d was shown", pageCount+1)
		}
		shown := input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
		if strings.Contains(shown, "The last place.") {
			input.feed("\r")
			break
		}
		input.feed("\r")
		if input.view.lifetime.private == nil || !strings.Contains(input.view.frame.hint, "Page Down") {
			t.Fatalf("Enter on page %d left the hint %q", pageCount+1, input.view.frame.hint)
		}
		input.feed("\x1b[6~")
	}
	if pageCount == 0 || input.view.lifetime.private != nil || input.view.frame.hint != "Redacted on this device." {
		t.Fatalf("after %d pages the hint is %q", pageCount+1, input.view.frame.hint)
	}
	input = result()
	input.decoder.emit(input.receive, urHarnessKeyEscape, "")
	if input.view.lifetime.private != nil {
		t.Fatal("Escape left the result standing")
	}
}

// A long tainted request must be read from the warning through its last
// line. Escape parks the request without invoking either answer.
func TestUrHarnessConsoleHumanTakeover(t *testing.T) {
	value := "synthetic plum"
	input := newTestUrHarnessConsoleInput("my draft", 8, 256)
	request := &sidecar.HumanInputRequest{RequestId: sidecar.NewId(), AgentId: sidecar.NewId(), AgentName: "demo-helper", Task: "make a note", Tainted: true, Call: strings.Repeat("x", 210) + " ⟦ask:code:Demo⟧", Destination: sidecar.HumanDestination{Origin: "https://demo.example:443"}, Fields: []sidecar.HumanInputField{{Kind: "code", Label: "Demo"}}}
	owner := &urHarnessConsolePrivacy{ctx: t.Context(), human: request, otherDevice: "demo-phone"}
	if input.view.beginHuman(owner) || !strings.Contains(input.view.frame.hint, "demo-phone") {
		t.Fatal("device without presence opened a field")
	}
	var held []byte
	submitted := 0
	cancelled := 0
	owner.decline = func(sidecar.Id) { cancelled++ }
	owner.submit = func(ctx context.Context, shown *sidecar.HumanInputRequest, values [][]byte, uses []string) error {
		submitted++
		held = values[0]
		if shown.RequestId != request.RequestId || string(held) != value || len(uses) != 1 || uses[0] != "" {
			t.Fatal("wrong request or field")
		}
		return nil
	}
	if !input.view.beginHuman(owner) {
		t.Fatal("missing prompt")
	}
	input.feed(value + "\x1b")
	before := input.view.lifetime.private.values[0]
	input.decoder.expireEscape(input.decoder.escape, input.receive)
	if cancelled != 0 || submitted != 0 || input.view.frame.draft != "my draft" || !bytes.Equal(before, make([]byte, len(value))) {
		t.Fatal("escape lost the draft, retained input or answered")
	}
	if !input.view.beginHuman(owner) {
		t.Fatal("request not parked")
	}
	input.feed(value + "\x1b[C")
	size := urHarnessConsoleSize{columns: 42, rows: 8}
	for page := 0; page < 20; page++ {
		frame := input.view.frame
		visible := frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
		if strings.Contains(visible, value) || strings.Contains(visible, "my draft") || page == 0 && !strings.Contains(visible, "outside content") {
			t.Fatal("taint missing or private text exposed")
		}
		if page == 0 && !strings.Contains(visible, `Your agent "demo-helper"`) {
			t.Fatal("the agent is not named as it names itself")
		}
		if int(frame.review.next.Load()) == len(frame.privateText) {
			break
		}
		input.feed("\r")
		if submitted != 0 {
			t.Fatal("submitted a partially visible call")
		}
		input.feed("\x1b[6~")
	}
	input.feed("\r")
	if submitted != 1 || cancelled != 0 || !bytes.Equal(held, make([]byte, len(value))) || input.view.frame.draft != "my draft" {
		t.Fatal("incorrect submission or private input retained")
	}
	input.checkIntents(t)
}

// A value asked afresh because its name is saved for another destination
// can be used for the run, and Save is never offered for it.
func TestUrHarnessConsoleHumanTakenName(t *testing.T) {
	input := newTestUrHarnessConsoleInput("", 0, 256)
	size := urHarnessConsoleSize{columns: 96, rows: 20}
	owner := &urHarnessConsolePrivacy{ctx: t.Context(),
		human: &sidecar.HumanInputRequest{
			RequestId: sidecar.NewId(), AgentId: sidecar.NewId(), Task: "example", Call: "⟦secret:Demo⟧",
			Destination: sidecar.HumanDestination{Origin: "https://demo.example:443", ConnectionId: sidecar.NewId()},
			Fields:      []sidecar.HumanInputField{{Kind: "token", Label: "Demo"}}, SavedNames: []string{"Demo"},
		},
		submit: func(context.Context, *sidecar.HumanInputRequest, [][]byte, []string) error { return nil },
	}
	if !input.view.beginHuman(owner) {
		t.Fatal("missing prompt")
	}
	input.feed("synthetic-one\x1b[C\x1b[C")
	screen := input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
	if strings.Contains(screen, "Save to my vault") || !strings.Contains(screen, "Use for this run") {
		t.Fatal("the dialog offers to save over a name the person already saved")
	}
	input.checkIntents(t)
}

// A run that read outside content is offered what the person types for one use or saved for its destination, never for the
// rest of the run.
func TestUrHarnessConsoleHumanTaintedOffersNoUseForTheRun(t *testing.T) {
	for _, tainted := range []bool{false, true} {
		input := newTestUrHarnessConsoleInput("", 0, 256)
		size := urHarnessConsoleSize{columns: 96, rows: 20}
		owner := &urHarnessConsolePrivacy{ctx: t.Context(),
			human: &sidecar.HumanInputRequest{
				RequestId: sidecar.NewId(), AgentId: sidecar.NewId(), Task: "example", Call: "⟦ask:token:Demo⟧", Tainted: tainted,
				Destination: sidecar.HumanDestination{Origin: "https://demo.example:443", ConnectionId: sidecar.NewId()},
				Fields:      []sidecar.HumanInputField{{Kind: "token", Label: "Demo"}},
			},
			submit: func(context.Context, *sidecar.HumanInputRequest, [][]byte, []string) error { return nil },
		}
		if !input.view.beginHuman(owner) {
			t.Fatal("missing prompt")
		}
		input.feed("synthetic-one\x1b[C")
		screen := input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
		want := sidecar.HumanInputUseRun
		if tainted {
			want = sidecar.HumanInputSave
		}
		if use := input.view.lifetime.private.uses[0]; use != want || strings.Contains(screen, "for this run") == tainted {
			t.Errorf("a run that read outside content %v: the next choice is %q, shown as %q", tainted, use, screen)
		}
	}
}

// A reuse change requires rendering the updated approval. A saved
// reference takes no value, even from a paste, and cannot be saved again.
func TestUrHarnessConsoleHumanReuse(t *testing.T) {
	input := newTestUrHarnessConsoleInput("", 0, 256)
	size := urHarnessConsoleSize{columns: 96, rows: 20}
	display := func() string {
		return input.view.frame.layoutViewport(size, "", new(urHarnessConsoleScrollback), 0).screen()
	}
	request := &sidecar.HumanInputRequest{
		RequestId: sidecar.NewId(), AgentId: sidecar.NewId(), Task: "example",
		Call:        "⟦ask:text:First⟧ ⟦ask:token:Second⟧ ⟦secret:Third⟧",
		Destination: sidecar.HumanDestination{Origin: "https://demo.example:443", ConnectionId: sidecar.NewId()},
		Fields:      []sidecar.HumanInputField{{Kind: "text", Label: "First"}, {Kind: "token", Label: "Second"}, {Label: "Third", Saved: true}},
	}
	submitted := false
	owner := &urHarnessConsolePrivacy{ctx: t.Context(), human: request,
		submit: func(_ context.Context, _ *sidecar.HumanInputRequest, values [][]byte, uses []string) error {
			submitted = true
			if len(uses) != 3 || uses[0] != sidecar.HumanInputUseRun || uses[1] != sidecar.HumanInputSave || uses[2] != "" || len(values[2]) != 0 {
				t.Fatal("reuse choices were lost or the saved value came from the terminal")
			}
			return nil
		},
	}
	if !input.view.beginHuman(owner) || !strings.Contains(display(), "Use once") {
		t.Fatal("reuse was not off by default")
	}
	input.feed("synthetic-one\x1b[C\r")
	if !strings.Contains(display(), "Use for this run") || input.view.lifetime.private.index != 0 {
		t.Fatal("a changed choice was submitted without review")
	}
	input.feed("\rsynthetic-two\x1b[C\x1b[C")
	if !strings.Contains(display(), "Save to my vault") {
		t.Fatal("missing save choice")
	}
	input.feed("\rignored-paste\x1b[C")
	if !strings.Contains(display(), "Use your saved") || len(input.view.lifetime.private.values[2]) != 0 {
		t.Fatal("a saved reference allowed editing")
	}
	input.feed("\r")
	if !submitted || input.view.lifetime.private != nil {
		t.Fatal("the host did not receive the reviewed choice")
	}
	input.checkIntents(t)
}

package cli

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/urnetwork/sidecar"
)

// This computer holds no unsaved work, and no message waits: what stands beside the open threads (cmd_threads_left.go).
func registerTestNothingHere(t *testing.T, daemon *sidecar.Daemon) {
	t.Helper()
	for name, reply := range map[string]any{
		sidecar.DaemonMethodKeptCount:            &sidecar.DaemonKeptReply{},
		sidecar.DaemonMethodApprovalsAppRequests: &sidecar.DaemonApprovalsAppReply{},
	} {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return reply, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// Drive the live decoder against a private control socket. The fake daemon verifies the typed
// selection before answering and rejects any apply missing the exact earlier preview.
func TestUrHarnessConsoleThreadKeys(t *testing.T) {
	ctx := t.Context()
	id := strings.Repeat("1", 32)
	var previews, applies atomic.Int64
	review := &sidecar.ThreadReview{Cursor: "open", Work: 1, Amber: true, Groups: []sidecar.ThreadReviewGroup{
		{Kind: "repository", Name: "app", Rows: []*sidecar.ThreadReviewRow{{HarnessThreadView: sidecar.HarnessThreadView{
			Id: id, State: "open", Kind: "work", Title: "Fix the view\n/abort", Repository: "app",
		}}}},
	}}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(d *sidecar.Daemon) {
		registerTestNothingHere(t, d)
		for _, name := range []string{sidecar.ThreadDaemonList, sidecar.ThreadDaemonPreview, sidecar.ThreadDaemonApply} {
			err := d.RegisterMethod(&sidecar.DaemonMethod{Name: name, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var p sidecar.ThreadDaemonParams
				if err := json.Unmarshal(call.Params, &p); err != nil {
					return nil, err
				}
				if name == sidecar.ThreadDaemonList && !call.Confirmed {
					return review, nil
				}
				if p.Choice == nil || p.Choice.Id != id || p.Choice.Verb != sidecar.ThreadFinish {
					return nil, sidecar.ErrThreadInvalid
				}
				if name == sidecar.ThreadDaemonPreview && !call.Confirmed && p.Digest == "" {
					previews.Add(1)
					return &sidecar.ThreadPreview{Title: "Finish reviewed work", Lines: []string{"Exact merge"}, Digest: "approved"}, nil
				}
				if name == sidecar.ThreadDaemonApply && p.Digest == "approved" && call.Confirmed {
					applies.Add(1)
					return nil, nil
				}
				return nil, sidecar.ErrThreadInvalid
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	renderer := sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Settings: sidecar.DefaultHarnessSettings(), Out: transcript})
	screen := &urHarnessLiveScreen{view: &urHarnessView{cli: cli, person: true, renderer: renderer, agent: &sidecar.HarnessAgentReply{Run: "run"}}, settings: defaultUrHarnessConsoleSettings(), transcript: transcript}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	screen.refreshPills(ctx)
	// what this computer holds was read, or the list begins with the word that it couldn't be
	screen.threadSnapshot(urHarnessLeftOpen{review: review, here: urLeftHere{kept: urKeptCount{read: true}, held: urHeldCount{read: true}}})
	size := urHarnessConsoleSize{columns: 100, rows: 24}
	show := func(text string) {
		t.Helper()
		body := screen.layout(size).screen()
		if !strings.Contains(body, text) {
			t.Fatalf("missing %q in %q", text, body)
		}
	}
	send := func(text string) {
		decoder.feed([]byte(text), func(event *urHarnessConsoleInputEvent) { screen.receive(ctx, event) })
	}
	const down = "\x1b[B"
	show("0 questions · 1 unmerged")
	show("\x1b[38;5;214m")
	send("/threads\r")
	show("Fix the view /abort")
	send(down + "\r")
	show("Finish")
	show("Drop")
	send(down + "\r")
	show("Exact merge")
	show("Confirm finish")
	if previews.Load() != 1 || applies.Load() != 0 {
		t.Fatal("effect before confirmation")
	}
	decoder.emit(func(event *urHarnessConsoleInputEvent) { screen.receive(ctx, event) }, urHarnessKeyEscape, "")
	if screen.input.focus != urHarnessFocusPrompt || applies.Load() != 0 {
		t.Fatal("escape changed work")
	}
	send("/threads\r" + down + "\r" + down + "\r" + down + "\r")
	if applies.Load() != 1 || previews.Load() != 2 {
		t.Fatalf("previews %d, applies %d", previews.Load(), applies.Load())
	}
	screen.threadSnapshot(urHarnessLeftOpen{review: &sidecar.ThreadReview{Cursor: "next"}})
	if screen.input.focus != urHarnessFocusPrompt {
		t.Fatal("selection survived a new review")
	}
}

// Empty and missing reviews are different states, and transient needs remain a separate pill.
func TestUrHarnessConsoleThreadIndicator(t *testing.T) {
	saved := urLeftHere{kept: urKeptCount{read: true}, held: urHeldCount{read: true}}
	frame := urHarnessConsoleFrame{threadShown: true, threads: urHarnessLeftOpen{review: &sidecar.ThreadReview{}, here: saved}, needsYouCount: 1}
	labels := func(width int) string { rows, _, _ := frame.footer(width); return strings.Join(rows, " ") }
	if text := labels(100); !strings.Contains(text, "[Needs you 1]") || !strings.HasSuffix(text, "[Nothing left behind]") {
		t.Fatal(text)
	}
	// the person may wipe the computer on this word, so work kept in a folder counts, and one that wasn't read too
	for kept, want := range map[urKeptCount]string{{read: true, count: 2}: "[Unsaved work]", {}: "[Couldn't check for unsaved work]", {refused: true}: "[No open threads]"} {
		frame.threads.here.kept = kept
		if text := labels(100); !strings.HasSuffix(text, want) || strings.Contains(text, "Nothing left behind") {
			t.Errorf("%+v is drawn as %q", kept, text)
		}
	}
	// and so does a message that waits for the person's yes
	for held, want := range map[urHeldCount]string{{read: true, count: 1}: "[Left open]", {}: "[No open threads]", {refused: true}: "[No open threads]"} {
		frame.threads.here = urLeftHere{kept: saved.kept, held: held}
		if text := labels(100); !strings.HasSuffix(text, want) {
			t.Errorf("%+v is drawn as %q", held, text)
		}
	}
	frame.threads = urHarnessLeftOpen{review: &sidecar.ThreadReview{Work: 3, Questions: 2}, here: urLeftHere{kept: urKeptCount{read: true, count: 1}}}
	if text := labels(100); !strings.Contains(text, "[2 questions · 3 unmerged · Unsaved work]") {
		t.Errorf("counts beside unsaved work: %q", text)
	}
	frame.threads.here = saved
	if !strings.Contains(labels(34), "5 open") || !strings.Contains(labels(100), "2 questions · 3 unmerged") {
		t.Fatal("wrong count")
	}
	frame.threads = urHarnessLeftOpen{here: saved}
	if strings.Contains(labels(100), "Nothing left behind") {
		t.Fatal("failed read counted as zero")
	}
}

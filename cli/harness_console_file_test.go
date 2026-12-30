// The console must end its keyboard ownership before acquiring another.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A failed cleanup cancels the handoff. Even a queued editor cannot
// acquire the controlling terminal if the original owner did not leave.
func TestUrOpenConsoleGuardFailure(t *testing.T) {
	problem := errors.New("restore failed")
	console := &urHarnessConsole{local: func(ctx context.Context, in io.Reader, out io.Writer, args urHarnessConsoleArgs) (bool, error) {
		args.file.agent = "agent"
		args.file.words = "secret.md"
		return true, problem
	}}
	cli := &urCli{}
	handled, err := cli.fileConsole(console).local(t.Context(), nil, nil, urHarnessConsoleArgs{})
	if !handled || !errors.Is(err, problem) {
		t.Fatal("lost the failed cleanup")
	}
}

// The same four choices appear in the same order as the phone. No
// keystroke from the file itself can select one of those actions.
func TestUrOpenConsoleChoices(t *testing.T) {
	menu := &urConsoleConflict{}
	for index, want := range []string{"mine", "theirs", "copy", "resolve"} {
		if index > 0 {
			menu.key(27, "[B")
		}
		if _, done, _ := menu.key('m', ""); done {
			t.Fatal("text accepted as a choice")
		}
		if choice, done, err := menu.key('\r', ""); err != nil || !done || choice != want {
			t.Fatalf("choice %d gave %q", index, choice)
		}
	}
	menu.key(27, "[A")
	if menu.selected != 2 {
		t.Fatal("up did not select the preceding choice")
	}
	if choice, done, err := menu.key(27, ""); choice != "" || !done || err != nil {
		t.Fatal("escape committed a choice")
	}
	if choice, done, err := menu.key(4, ""); choice != "" || !done || !errors.Is(err, errUrFileDetach) {
		t.Fatal("Ctrl-D did not leave the console")
	}
	result := &sidecar.FileEditorResult{Path: "notes\x1b[3J.txt", Writer: "A\x1b[1J", Text: "draft\x1b[0J"}
	frame := menu.frame(result, 80, 20)
	if strings.Count(frame, "\x1b") != 2 || !strings.Contains(frame, "> Save mine as a copy") {
		t.Fatalf("unsafe frame %q", frame)
	}
}

// A literal typed slash command requests a card. It never goes to the model.
func TestUrOpenConsoleSlash(t *testing.T) {
	screen := &urHarnessLiveScreen{view: &urHarnessView{person: true, agent: &sidecar.HarnessAgentReply{}}}
	if err := screen.submit(t.Context(), "/open notes from Tuesday"); err != nil || screen.fileCommand != "notes from Tuesday" {
		t.Fatal("wrong open selection")
	}
	for _, empty := range []string{"/open", "/open \nfix the tests"} {
		if err := screen.submit(t.Context(), empty); err == nil {
			t.Fatalf("empty command %q accepted", empty)
		}
	}
	// the prompt's other lines wait for the person, and never name a file
	screen.settings = defaultUrHarnessConsoleSettings()
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	screen.input.frame.insertPaste("/open notes/123.md\nfix the tests\nthen push")
	decoder.feed([]byte("\r"), func(event *urHarnessConsoleInputEvent) { screen.receive(t.Context(), event) })
	if screen.fileCommand != "notes/123.md" || screen.input.frame.draft != "fix the tests\nthen push" {
		t.Fatalf("opening %q left the prompt %q", screen.fileCommand, screen.input.frame.draft)
	}
}

// A page number is valid only while visible. A names-only result is
// never opened without an exact current card in the same workspace.
func TestUrOpenConsoleMore(t *testing.T) {
	for _, changed := range []bool{false, true} {
		tty := &testTty{lines: []string{"m", "500", "n", "p", "/needle", "1"}}
		editor := &urFileEditor{tty: tty}
		selected := &sidecar.FileCard{Path: "notes/needle.md", Location: "laptop", Why: "name"}
		shortlist := &sidecar.FileCardResult{More: 495}
		listing := &sidecar.FileCardResult{Coverage: []string{"build1 is offline"}}
		for i := range 499 {
			row := &sidecar.FileCard{Path: "docs/file.md", Location: "laptop", Why: "contents"}
			if i < 5 {
				shortlist.Cards = append(shortlist.Cards, row)
			}
			listing.Cards = append(listing.Cards, row)
		}
		listing.Cards = append(listing.Cards, selected)
		calls := 0
		editor.call = func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
			calls++
			if method != "files.card" || args.AgentId != "agent" || args.Host != "" {
				t.Fatal("changed host or agent")
			}
			if calls == 1 {
				if !args.NamesOnly || args.Query != "notes" {
					t.Fatal("expanded file contents")
				}
				return &sidecar.FileEditorAnswer{Card: listing}, nil
			}
			if args.NamesOnly || args.Path != selected.Path || args.Query != "" {
				t.Fatal("opened a hidden row")
			}
			card := &sidecar.FileCard{Path: args.Path, Preview: "fresh"}
			if changed {
				card.Path = "another file"
			}
			return &sidecar.FileEditorAnswer{Card: &sidecar.FileCardResult{Cards: []*sidecar.FileCard{card}}}, nil
		}
		card, err := editor.chooseConsoleCard(t.Context(), sidecar.FileOpenArgs{Query: "notes", AgentId: "agent"}, shortlist)
		if changed {
			if !errors.Is(err, sidecar.ErrFileVersionChanged) || card != nil {
				t.Fatal("displayed a substituted card")
			}
		} else if err != nil || card == nil || card.Preview != "fresh" {
			t.Fatalf("missing fresh card %+v %v", card, err)
		}
		if calls != 2 || len(tty.lines) != 0 {
			t.Fatal("unexpected hidden selection or file read")
		}
		for _, shown := range []string{"495 more", "500 matches", "build1 is offline", "1 match", "notes/needle.md", "Choose a displayed number"} {
			if !strings.Contains(tty.written.String(), shown) {
				t.Fatalf("did not show %q", shown)
			}
		}
	}
}

// One strong match shows its card with nothing to answer first, and says that weaker matches were left out.
func TestUrOpenConsoleStrongMatch(t *testing.T) {
	tty := &testTty{}
	editor := &urFileEditor{tty: tty}
	strong := &sidecar.FileCard{Path: "notes/attic.md", Location: "laptop", Why: "name"}
	card, err := editor.chooseConsoleCard(t.Context(), sidecar.FileOpenArgs{AgentId: "agent", Query: "attic"}, &sidecar.FileCardResult{Cards: []*sidecar.FileCard{strong}, More: 2})
	if err != nil || card != strong {
		t.Fatalf("the strong match gave %+v, %v", card, err)
	}
	if said := tty.written.String(); said != "2 more. Use /open with more words to find them.\n" {
		t.Errorf("the console said %q", said)
	}
}

// What became of the file is the notice the console shows as it is drawn again, and the agent of the session names the
// open, for a file outside its workspace too.
func TestUrOpenConsoleSaysWhatBecameOfTheFile(t *testing.T) {
	for _, words := range []string{"/shared/plan.pdf", "ur://dana/notes/plan.pdf", "out/plan.pdf"} {
		t.Chdir(t.TempDir())
		target, err := filepath.Abs("plan.pdf")
		if err != nil {
			t.Fatal(err)
		}
		agents := make(chan string, 8)
		daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
			for method, answer := range map[string]*sidecar.FileEditorAnswer{
				"files.card":     {Card: &sidecar.FileCardResult{Cards: []*sidecar.FileCard{{Name: "plan.pdf", Path: words, Kind: "application/pdf", HandOver: true}}}},
				"files.open":     {Editor: &sidecar.FileEditorResult{SessionId: "editor", Path: words, State: "opened"}},
				"files.export":   {Export: &sidecar.FileExportData{Name: "plan.pdf", Ticket: "ticket", Content: []byte("synthetic")}},
				"files.disclose": {},
				"files.leave":    {},
			} {
				if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: method, Handler: func(_ context.Context, call *sidecar.DaemonCall) (any, error) {
					args := &sidecar.FileEditorCall{}
					if err := json.Unmarshal(call.Params, args); err != nil {
						return nil, err
					}
					if method == "files.card" || method == "files.open" {
						agents <- args.AgentId
					}
					return answer, nil
				}}); err != nil {
					t.Fatal(err)
				}
			}
		})
		cli, _, _ := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"", ""}}, nil }
		notices := []string{}
		console := &urHarnessConsole{local: func(ctx context.Context, in io.Reader, out io.Writer, args urHarnessConsoleArgs) (bool, error) {
			notices = append(notices, args.file.notice)
			if len(notices) == 1 {
				args.file.agent, args.file.words = "agent", words
			}
			return true, nil
		}}
		if handled, err := cli.fileConsole(console).local(t.Context(), nil, nil, urHarnessConsoleArgs{}); !handled || err != nil {
			t.Fatalf("%s: %t, %v", words, handled, err)
		}
		if want := []string{"", "Exported to " + target}; !slices.Equal(notices, want) {
			t.Errorf("%s: the console shows %q, not %q", words, notices, want)
		}
		if len(agents) != 2 {
			t.Fatalf("%s: %d cards and opens", words, len(agents))
		}
		for range 2 {
			if agent := <-agents; agent != "agent" {
				t.Errorf("%s: asked for as agent %q", words, agent)
			}
		}
	}
}

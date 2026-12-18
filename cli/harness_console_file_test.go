// The console must end its keyboard ownership before acquiring another.
package main

import (
	"context"
	"errors"
	"io"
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
	screen := &urHarnessLiveScreen{}
	if err := screen.submit(t.Context(), "/open notes from Tuesday"); err != nil || screen.fileCommand != "notes from Tuesday" {
		t.Fatal("wrong open selection")
	}
	if err := screen.submit(t.Context(), "/open"); err == nil {
		t.Fatal("empty command accepted")
	}
}

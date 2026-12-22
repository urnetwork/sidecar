// The terminal guard stops and joins its keyboard worker, restores the
// display and returns to this wrapper before any editor acquires a tty.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/urnetwork/sidecar"
	"golang.org/x/term"
)

// A pending request comes from Enter on the person's own /open prompt.
type urHarnessConsoleFile struct {
	agent  string
	words  string
	notice string
}

// Ctrl-D leaves the entire console after the final draft checkpoint.
var errUrFileDetach = errors.New("file editor detached")

// No decoder, poller or ANSI guard is alive between visits. While the
// editor runs the agent continues in the daemon. Reopen the same agent
// and run the complete controlling-display admission again.
func (self *urCli) fileConsole(console *urHarnessConsole) *urHarnessConsole {
	if console == nil || console.local == nil {
		return console
	}
	visit := console.local
	console.local = func(ctx context.Context, input io.Reader, output io.Writer, args urHarnessConsoleArgs) (bool, error) {
		request := &urHarnessConsoleFile{}
		args.file = request
		for {
			handled, err := visit(ctx, input, output, args)
			if err != nil || !handled || request.words == "" {
				// A failed re-admission must never fall through and start plain ur.
				return handled || request.agent != "", err
			}
			if err := ctx.Err(); err != nil {
				return true, err
			}
			var said string
			said, err = self.openConsoleFile(ctx, args.network, request.agent, request.words)
			request.words, request.notice = "", urSearchSafe(said)
			if errors.Is(err, errUrFileDetach) {
				return true, nil
			}
			if err != nil && !errors.Is(err, errUrFilePrompt) {
				request.notice = urSearchSafe(err.Error())
			}
		}
	}
	return console
}

// Resolve a bare name in the active workspace first. A person's words
// may select files, never a host or a different agent. Answers what the
// console shows of the edit as it comes back.
func (self *urCli) openConsoleFile(ctx context.Context, network, agent, words string) (string, error) {
	tty, err := self.openTty()
	if err != nil {
		return "", errUrNoTty
	}
	defer tty.Close()
	editor := &urFileEditor{tty: tty, console: true, call: func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		args.Network = network
		var answer sidecar.FileEditorAnswer
		if err := self.callDaemon(ctx, method, args, true, &answer); err != nil {
			return nil, err
		}
		return &answer, nil
	}, clear: func(ctx context.Context) error { return self.clearConsoleDraft(ctx, network, agent) }}
	// the agent names the session that records the open, for a file outside its workspace too
	selection := sidecar.FileOpenArgs{Path: words, AgentId: agent}
	reply, err := editor.call(ctx, "files.card", &sidecar.FileEditorCall{FileOpenArgs: selection})
	if selection.AgentId != "" && !strings.Contains(words, "/") && (err != nil || reply.Card == nil || len(reply.Card.Cards) == 0) {
		selection.Query, selection.Path = words, ""
		reply, err = editor.call(ctx, "files.card", &sidecar.FileEditorCall{FileOpenArgs: selection})
	}
	if err != nil {
		return "", err
	}
	card, err := editor.chooseConsoleCard(ctx, selection, reply.Card)
	if err != nil || card == nil {
		return "", err
	}
	selection.Path, selection.Query = card.Path, ""
	err = editor.openCard(ctx, self.getenv, card, selection, true)
	return editor.said, err
}

// Mark unsaved text without embedding any part of the file in a status.
func (self *urFileEditor) status(view *urFileView) string {
	name := self.opened.Path
	if self.opened.State == "draft" || self.opened.State == "waiting" || string(view.text) != self.opened.Text {
		name += " · unsaved"
	}
	return name
}

// CN17's menu is independent of file contents and arrow keys never edit.
type urConsoleConflict struct {
	selected int
}

// Fixed in the same order as the phone's conflict choices.
var urConsoleConflictOptions = []struct{ label, choice string }{
	{label: "Keep mine", choice: "mine"},
	{label: "Take theirs", choice: "theirs"},
	{label: "Save mine as a copy", choice: "copy"},
	{label: "Resolve here", choice: "resolve"},
}

// Only Enter takes a choice. Pasted text is discarded by the caller.
func (self *urConsoleConflict) key(key rune, sequence string) (choice string, done bool, err error) {
	switch key {
	case 4:
		return "", true, errUrFileDetach
	case 27:
		switch sequence {
		case "":
			return "", true, nil
		case "[A", "[D":
			self.selected = max(0, self.selected-1)
		case "[B", "[C":
			self.selected = min(len(urConsoleConflictOptions)-1, self.selected+1)
		}
	case '\r', '\n':
		return urConsoleConflictOptions[self.selected].choice, true, nil
	}
	return "", false, nil
}

// Tainted paths and text are sanitized before clipping the terminal cells.
func (self *urConsoleConflict) frame(result *sidecar.FileEditorResult, columns, rows int) string {
	var out strings.Builder
	out.WriteString("\x1b[2J\x1b[H")
	line := func(text string) {
		out.WriteString(urHarnessConsoleClip(urSearchSafe(text), max(1, columns-1)))
		out.WriteString("\r\n")
	}
	label := "Changed while you edited · " + result.Path + " · " + result.Writer
	if result.ChangedSeconds > 0 {
		label += " · " + time.Unix(result.ChangedSeconds, 0).Local().Format("15:04")
	}
	line(label)
	available := rows - len(urConsoleConflictOptions) - 2
	for row := range strings.SplitSeq(result.Text, "\n") {
		if available <= 0 {
			break
		}
		line(row)
		available--
	}
	for i, option := range urConsoleConflictOptions {
		at := "  "
		if i == self.selected {
			at = "> "
		}
		line(at + option.label)
	}
	out.WriteString(urHarnessConsoleClip("↑ ↓ choose · Enter select · Esc prompt, keeps your draft", max(1, columns-1)))
	return out.String()
}

// The preceding Save has already sealed the person's draft. Cancellation
// and Escape have no further effect on the file or the checkpoint.
func (self *urFileEditor) consoleConflict(ctx context.Context, result *sidecar.FileEditorResult) (string, error) {
	reader, input, output, err := urFileSurface(self.tty)
	if err != nil {
		return "", err
	}
	raw, err := term.MakeRaw(input)
	if err != nil {
		return "", err
	}
	defer term.Restore(input, raw)
	fmt.Fprint(self.tty, urConsoleEnterScreen, urConsoleEnablePaste)
	defer fmt.Fprint(self.tty, urConsoleDisablePaste, urConsoleLeaveScreen, urConsoleResetStyle, urConsoleShowCursor)
	menu := &urConsoleConflict{}
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		columns, rows, err := term.GetSize(output)
		if err != nil || rows < len(urConsoleConflictOptions)+2 {
			return "", errUrNoTty
		}
		if _, err := io.WriteString(self.tty, menu.frame(result, columns, rows)); err != nil {
			return "", err
		}
		key, _, err := reader.ReadRune()
		if err != nil {
			return "", err
		}
		sequence := ""
		if key == 27 {
			sequence = urFileEscape(reader)
			if sequence == "[200~" {
				if _, err := urFilePaste(reader, self.opened.EditByteCount); err != nil {
					return "", err
				}
				continue
			}
		}
		if key == 3 {
			self.clearPrompt(ctx)
		}
		if choice, done, err := menu.key(key, sequence); done {
			return choice, err
		}
	}
}

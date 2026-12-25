// The controlling terminal owns raw mode only while ur's built-in
// editor is visible. Prompts and platform operations run outside it.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/urnetwork/sidecar"
	"golang.org/x/term"
)

// A pending sealed checkpoint is updated as keys arrive. No autosave
// operation commits a version, and leaving waits for the final draft.
type urFileCheckpoints struct {
	updates chan string
	done    chan error
	// The daemon's editor of the file, another one after the daemon restarted.
	session atomic.Pointer[string]
}

// Hands the newest text over. It takes the place of one that still waits.
func (self *urFileCheckpoints) keep(session, text string) {
	self.session.Store(&session)
	select {
	case <-self.updates:
	default:
	}
	self.updates <- text
}

// The worker owns its copy of the latest text and coalesces keystrokes.
func (self *urFileEditor) checkpoints(ctx context.Context) *urFileCheckpoints {
	queue := &urFileCheckpoints{updates: make(chan string, 1), done: make(chan error, 1)}
	session := self.opened.SessionId
	queue.session.Store(&session)
	go func() {
		timer := time.NewTicker(sidecar.DefaultFileEditorSettings().DraftInterval)
		defer timer.Stop()
		var text string
		var dirty, began bool
		flush := func() error {
			if !dirty {
				return nil
			}
			err := self.draft(context.WithoutCancel(ctx), *queue.session.Load(), text)
			dirty = err != nil
			return err
		}
		for {
			select {
			case current, ok := <-queue.updates:
				if !ok {
					queue.done <- flush()
					return
				}
				text, dirty = current, true
				// Establish the writer hold on the first edit. Later keystrokes coalesce.
				if !began {
					began = true
					_ = flush()
				}
			case <-timer.C:
				_ = flush()
			}
		}
	}()
	return queue
}

// Flip modes at a prompt boundary and preserve undo history across Export.
func (self *urFileEditor) builtin(ctx context.Context, text, choice string) error {
	reader, input, output, err := urFileSurface(self.tty)
	if err != nil {
		return err
	}
	view := &urFileView{text: []rune(text), readOnly: self.opened.ReadOnly}
	for {
		raw, err := term.MakeRaw(input)
		if err != nil {
			return err
		}
		action, err := func() (string, error) {
			defer term.Restore(input, raw)
			fmt.Fprint(self.tty, urConsoleEnterScreen, urConsoleEnablePaste)
			defer fmt.Fprint(self.tty, urConsoleDisablePaste, urConsoleLeaveScreen, urConsoleResetStyle, urConsoleShowCursor)
			checkpoints := self.checkpoints(ctx)
			action, err := self.editKeys(ctx, reader, input, output, view, checkpoints)
			close(checkpoints.updates)
			if checkpointErr := <-checkpoints.done; checkpointErr != nil {
				if err := self.rescue(ctx, string(view.text), checkpointErr); err != nil {
					return "", err
				}
			}
			return action, err
		}()
		if err != nil {
			return err
		}
		switch action {
		case "detach":
			return errUrFileDetach
		case "save":
			return self.save(ctx, string(view.text), choice)
		case "export":
			if _, err := self.export(ctx); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

// Process a complete gesture before redrawing. A bracketed paste is
// always text. It cannot issue Ctrl-S, leave, or confirm an export.
func (self *urFileEditor) editKeys(ctx context.Context, reader *bufio.Reader, input, output int, view *urFileView, checkpoints *urFileCheckpoints) (string, error) {
	interval := sidecar.DefaultFileEditorSettings().DraftInterval
	next := time.Now().Add(interval)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		columns, rows, err := term.GetSize(output)
		if err != nil || columns < 12 || rows < 3 {
			return "", errUrNoTty
		}
		if _, err := io.WriteString(self.tty, view.frame(columns, rows, self.status(view))); err != nil {
			return "", err
		}
		if reader.Buffered() == 0 {
			if time.Until(next) <= 0 {
				if self.unkept.Load() && self.reattach(ctx) {
					checkpoints.keep(self.opened.SessionId, string(view.text))
				}
				self.refresh(ctx, view)
				next = time.Now().Add(interval)
				continue
			}
			ready, err := urFileInputReady(input, time.Until(next))
			if err != nil {
				return "", err
			}
			if !ready {
				continue
			}
		}
		key, _, err := reader.ReadRune()
		if err != nil {
			return "", err
		}
		changed := false
		switch key {
		case 4:
			if self.console {
				return "detach", nil
			}
			return "leave", nil
		case 5:
			return "export", nil
		case 19:
			if view.readOnly == "" {
				return "save", nil
			}
		case 6:
			view.find = !view.find
			view.locate(false)
		case 26:
			changed = view.history(false)
		case 25:
			changed = view.history(true)
		case 3:
			self.clearPrompt(ctx)
			if view.find {
				view.query = nil
				view.locate(false)
			}
		case 27:
			sequence := urFileEscape(reader)
			switch sequence {
			case "":
				if view.find && !self.console {
					view.find = false
					continue
				}
				return "leave", nil
			case "[A":
				view.move(-1)
			case "[B":
				view.move(1)
			case "[C":
				view.cursor = min(view.cursor+1, len(view.text))
			case "[D":
				view.cursor = max(0, view.cursor-1)
			case "[5~":
				view.move(-(rows - 2))
			case "[6~":
				view.move(rows - 2)
			case "[3~":
				if view.cursor < len(view.text) {
					changed = view.edit(view.cursor, 1, nil)
				}
			case "[200~":
				body, err := urFilePaste(reader, self.opened.EditByteCount)
				if err != nil {
					return "", err
				}
				if view.find {
					view.query = append(view.query, body...)
					view.locate(false)
				} else {
					changed = view.edit(view.cursor, 0, body)
				}
			}
		case 8, 127:
			if view.find {
				if len(view.query) > 0 {
					view.query = view.query[:len(view.query)-1]
					view.locate(false)
				}
			} else if view.cursor > 0 {
				changed = view.edit(view.cursor-1, 1, nil)
			}
		default:
			if key == '\r' {
				key = '\n'
			}
			if view.find {
				if key == '\n' {
					view.locate(true)
				} else if !unicode.IsControl(key) {
					view.query = append(view.query, key)
					view.locate(false)
				}
			} else if !unicode.IsControl(key) || key == '\n' || key == '\t' {
				changed = view.edit(view.cursor, 0, []rune{key})
			}
		}
		if changed {
			view.edited = true
			checkpoints.keep(self.opened.SessionId, string(view.text))
		}
	}
}

// A bare Escape leaves the editor. CSI key sequences end at the first
// final byte. No sequence data is interpreted as screen output.
func urFileEscape(reader *bufio.Reader) string {
	if reader.Buffered() == 0 {
		return ""
	}
	first, err := reader.ReadByte()
	if err != nil || first != '[' {
		return ""
	}
	b := []byte{first}
	for len(b) < len("[200~") {
		next, err := reader.ReadByte()
		if err != nil {
			return ""
		}
		b = append(b, next)
		if next >= 0x40 && next <= 0x7e {
			return string(b)
		}
	}
	return ""
}

// Consume through the paste terminator, including on overflow.
func urFilePaste(reader *bufio.Reader, limit int) ([]rune, error) {
	end := []byte(urHarnessPasteEnd)
	var body []byte
	var overflow bool
	for {
		b, err := reader.ReadByte()
		if err != nil {
			return nil, err
		}
		body = append(body, b)
		if len(body) > limit+len(end) {
			// Keep only the possible terminator. Trailing control keys belong
			// to this paste and must never reach the next prompt.
			overflow = true
			body = append(body[:0], body[len(body)-len(end):]...)
		}
		if len(body) >= len(end) && slices.Equal(body[len(body)-len(end):], end) {
			if overflow {
				return nil, sidecar.ErrFileEditorReadOnly
			}
			value := string(body[:len(body)-len(end)])
			return []rune(strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(value)), nil
		}
	}
}

// Write an explicit copy and report the disclosure only on completion.
// Answers the path of the copy, "" where none was made.
func (self *urFileEditor) export(ctx context.Context) (string, error) {
	name, err := filepath.Abs(filepath.Base(filepath.FromSlash(self.opened.Path)))
	if err != nil {
		return "", err
	}
	selection, err := self.ask(ctx, fmt.Sprintf("%s\nExport to [%s] ", sidecar.FileExportWarning, urSearchSafe(name)))
	if err != nil {
		return "", err
	}
	if selection != "" {
		name = selection
	}
	var expected os.FileInfo
	if info, err := os.Lstat(name); err == nil {
		if !info.Mode().IsRegular() {
			return "", errors.New("select a regular file")
		}
		consent, err := self.ask(ctx, fmt.Sprintf("Replace %s? [y/N] ", urSearchSafe(name)))
		if err != nil || !strings.EqualFold(consent, "y") {
			return "", err
		}
		expected = info
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	prepare := func() (*sidecar.FileEditorAnswer, error) {
		return self.call(ctx, "files.export", &sidecar.FileEditorCall{SessionId: self.opened.SessionId, Choice: "export"})
	}
	answer, err := prepare()
	if err != nil && self.reattach(ctx) {
		// the daemon restarted while the person named the copy
		answer, err = prepare()
	}
	if err != nil {
		return "", err
	}
	if answer.Export == nil || answer.Export.Ticket == "" {
		return "", sidecar.ErrFileExportCanceled
	}
	report := &sidecar.FileEditorCall{SessionId: self.opened.SessionId, Ticket: answer.Export.Ticket}
	err = urFileWriteExport(name, answer.Export.Content, expected)
	if err == nil {
		// the folder's name, as an app's picker reports it
		report.Destination = &sidecar.FileDestination{Kind: "folder"}
		if folder, err := filepath.Abs(filepath.Dir(name)); err == nil {
			report.Destination.Target = filepath.Base(folder)
		}
	}
	_, recordErr := self.call(context.WithoutCancel(ctx), "files.disclose", report)
	if err != nil {
		return "", err
	}
	return name, recordErr
}

// A new path is create-only. Replacement requires the same file the
// person confirmed, checked after the completed temporary write.
func urFileWriteExport(name string, content []byte, expected os.FileInfo) error {
	file, err := os.CreateTemp(filepath.Dir(name), ".ur-export-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(content)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if expected == nil {
		err := urFileLink(file.Name(), name)
		if err == nil || errors.Is(err, os.ErrExist) {
			return err
		}
		return urFileCreateExport(name, content)
	}
	current, err := os.Lstat(name)
	if err != nil || !os.SameFile(current, expected) || !current.ModTime().Equal(expected.ModTime()) || current.Size() != expected.Size() {
		return sidecar.ErrFileVersionChanged
	}
	return os.Rename(file.Name(), name)
}

// Gives the finished copy its name, and never replaces a file.
var urFileLink = os.Link

// The copy written under its own name, where the file system has no hard links, as a memory stick's often has none. It
// never replaces a file, and a write that fails leaves none.
func urFileCreateExport(name string, content []byte) error {
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(content)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

// A clean editor follows changes under the original route. Do not move
// the save basis until a second, independently authorized open succeeds.
// A dirty session only learns which agent is waiting for this file.
func (self *urFileEditor) refresh(ctx context.Context, view *urFileView) {
	current := self.opened
	answer, err := self.call(ctx, "files.status", &sidecar.FileEditorCall{SessionId: current.SessionId})
	if err == nil {
		if answer == nil || answer.Editor == nil || answer.Editor.SessionId != current.SessionId {
			return
		}
		status := answer.Editor
		view.waiter = status.Waiter
		if status.State != "changed" || status.Path != current.Path {
			return
		}
	} else if strings.Contains(err.Error(), sidecar.ErrFileEditorBusy.Error()) || string(view.text) != current.Text {
		// the daemon is at work on this editor, or the text is a merge that waits for the person, which the file has not
		return
	}
	// The file changed, or the daemon restarted and knows no editor of before, which would follow nothing any more.
	if view.edited || current.State != "opened" || time.Now().Before(self.reopenTime) {
		return
	}
	reopened, err := self.call(ctx, "files.open", &sidecar.FileEditorCall{FileOpenArgs: self.selection})
	if err != nil || reopened == nil || reopened.Editor == nil {
		return
	}
	next := reopened.Editor
	if next.SessionId == "" || next.SessionId == current.SessionId {
		return
	}
	leave := next.SessionId
	if next.State == "opened" && next.Path == current.Path && next.Version != "" {
		leave = current.SessionId
		self.opened = next
		view.text = []rune(next.Text)
		view.cursor = min(view.cursor, len(view.text))
		view.readOnly = next.ReadOnly
		view.waiter = ""
		if view.find {
			cursor := view.cursor
			view.locate(false)
			view.cursor = cursor
		}
	} else {
		// each opening is told in the file's record, so one that brings nothing is not repeated with every look
		self.reopenTime = time.Now().Add(sidecar.DefaultFileEditorSettings().RetryInterval)
	}
	self.call(context.WithoutCancel(ctx), "files.leave", &sidecar.FileEditorCall{SessionId: leave})
}

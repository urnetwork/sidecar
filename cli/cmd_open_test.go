// Terminal gestures and private-copy behavior use synthetic content.
package main

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Paths never become shell fragments and no editor is hardcoded.
func TestUrOpenSelection(t *testing.T) {
	env := map[string]string{"EDITOR": "e --wait", "VISUAL": "v --wait"}
	get := func(name string) string { return env[name] }
	look := func(name string) (string, error) {
		if name == "editor" {
			return "/bin/editor", nil
		}
		return "", os.ErrNotExist
	}
	if urFileCommand(get, look) != "v --wait" {
		t.Fatal("VISUAL lost")
	}
	delete(env, "VISUAL")
	if urFileCommand(get, look) != "e --wait" {
		t.Fatal("EDITOR lost")
	}
	delete(env, "EDITOR")
	if urFileCommand(get, look) != "editor" {
		t.Fatal("system editor lost")
	}
	if urFileCommand(get, func(string) (string, error) { return "", os.ErrNotExist }) != "" {
		t.Fatal("expected built-in editor")
	}
}

// A number is a rune offset, even before and after a wide glyph.
func TestUrOpenText(t *testing.T) {
	view := &urFileView{text: []rune("猫一\nabc\n猫二\n"), cursor: 1}
	if !view.edit(1, 0, []rune("🙂")) || view.cursor != 2 {
		t.Fatal("insert")
	}
	view.move(1)
	if view.text[view.cursor] != 'c' {
		t.Fatal("vertical move")
	}
	if !view.history(false) || string(view.text) != "猫一\nabc\n猫二\n" {
		t.Fatal("undo")
	}
	if !view.history(true) || string(view.text) != "猫🙂一\nabc\n猫二\n" {
		t.Fatal("redo")
	}
	view.query = []rune("猫")
	view.locate(true)
	if view.matches != 2 || view.cursor != 8 {
		t.Fatalf("second match at %d", view.cursor)
	}
	view.locate(true)
	if view.cursor != 0 {
		t.Fatal("find did not wrap")
	}
	view.readOnly = "read only"
	if view.edit(0, 1, nil) || view.history(false) {
		t.Fatal("read-only edit")
	}
}

// No file text can clear the screen or execute a save as pasted keys.
func TestUrOpenFrameAndPaste(t *testing.T) {
	text := "a\x1b[37m\x13\x04\n日本語\t"
	view := &urFileView{text: []rune(text)}
	frame := view.frame(32, 7, "notes\x1b[37m")
	if strings.Contains(frame, "\x1b[37m") || strings.ContainsAny(frame, "\x13\x04") {
		t.Fatal("terminal controls reached frame")
	}
	reader := bufio.NewReader(strings.NewReader(text + urHarnessPasteEnd + "Z"))
	paste, err := urFilePaste(reader, len(text))
	if err != nil || string(paste) != text {
		t.Fatalf("paste %q %v", paste, err)
	}
	if b, err := reader.ReadByte(); err != nil || b != 'Z' {
		t.Fatal("consumed next gesture")
	}
}

// Only the latest selected copy may be exported. An unwanted copy is
// never overwritten, even if it moved between the prompt and the write.
func TestUrOpenExportAndPrivateCopy(t *testing.T) {
	dir := t.TempDir()
	name := "a file; $USER.md"
	target := filepath.Join(dir, name)
	if err := urFileWriteExport(target, []byte("a\r\nb\r"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := urReadEditorCopy(dir, name, 6)
	if err != nil || got != "a\nb\n" {
		t.Fatalf("copy %q %v", got, err)
	}
	if _, err := urReadEditorCopy(dir, name, 3); err == nil {
		t.Fatal("oversize copy")
	}
	if err := urFileWriteExport(target, []byte("other"), nil); err == nil {
		t.Fatal("overwrote without consent")
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(target, target+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("new file"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := urFileWriteExport(target, []byte("ours"), before); !errors.Is(err, sidecar.ErrFileVersionChanged) {
		t.Fatal("replaced crossing file")
	}
	got, err = urReadEditorCopy(dir, name, 32)
	if err != nil || got != "new file" {
		t.Fatalf("crossing file %q %v", got, err)
	}
}

// A detach immediately after typing still seals the final text. No
// background draft operation may invoke Save.
func TestUrOpenInterruptedDraft(t *testing.T) {
	var last string
	observed := 0
	editor := &urFileEditor{opened: &sidecar.FileEditorResult{SessionId: "editor"}, call: func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		if method != "files.draft" || args.SessionId != "editor" || ctx.Err() != nil {
			return nil, errors.New("wrong operation")
		}
		last = args.Text
		observed++
		return &sidecar.FileEditorAnswer{}, nil
	}}
	ctx, cancel := context.WithCancel(t.Context())
	queue := editor.checkpoints(ctx)
	queue.updates <- "final text"
	cancel()
	close(queue.updates)
	if err := <-queue.done; err != nil || observed != 1 || last != "final text" {
		t.Fatalf("checkpoint %d %q %v", observed, last, err)
	}
}

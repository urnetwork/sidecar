// Terminal gestures and private-copy behavior use synthetic content.
package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
	for command, name := range map[string]string{"code --wait": "code", "/opt/tools/vim -n": "vim", `"/opt/my tools/edit" -w`: "edit",
		"TERM=dumb nano": "nano", `C:\tools\edit.exe /w`: "edit", "": "", "A=b": ""} {
		if got := urFileCommandName(command); got != name {
			t.Errorf("%q runs %q, not %q", command, got, name)
		}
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

// A person who stands in a folder through a link opens its files by their own paths. The path as typed comes first, and
// no name that only looks like the file's is searched for.
func TestUrOpenThroughALinkedFolder(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project, link := filepath.Join(root, "project"), filepath.Join(root, "link")
	if err := os.MkdirAll(filepath.Join(project, "docs"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, link); err != nil {
		t.Skip("this system makes no links")
	}
	file := filepath.ToSlash(filepath.Join(project, "docs", "notes.md"))
	var asked []string
	editor := &urFileEditor{call: func(_ context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		asked = append(asked, args.Path+args.Query)
		if method != "files.card" || args.Path != file {
			return nil, errors.New("not allowed")
		}
		return &sidecar.FileEditorAnswer{Card: &sidecar.FileCardResult{Cards: []*sidecar.FileCard{{Path: file}}}}, nil
	}}
	typed := filepath.ToSlash(filepath.Join(link, "docs", "notes.md"))
	card, err := editor.selectFile(t.Context(), link, "docs/notes.md")
	if err != nil || card.Path != file || !slices.Equal(asked, []string{typed, file}) {
		t.Fatalf("asked for %q and opened %v, %v", asked, card, err)
	}
	asked = nil
	if _, err := editor.selectFile(t.Context(), project, "docs/other.md"); err == nil || len(asked) != 1 {
		t.Fatalf("a file that is not there was asked for as %q, %v", asked, err)
	}
}

// The link may be the folder itself: `ur open .` standing in it, or the link by its name. The folder gives its files then.
func TestUrOpenALinkToAFolder(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project, link := filepath.Join(root, "project"), filepath.Join(root, "link")
	if err := os.Mkdir(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(project, link); err != nil {
		t.Skip("this system makes no links")
	}
	folder := filepath.ToSlash(project)
	editor := &urFileEditor{call: func(_ context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		if method != "files.card" || args.Path != folder {
			return nil, errors.New("not allowed")
		}
		return &sidecar.FileEditorAnswer{Card: &sidecar.FileCardResult{Cards: []*sidecar.FileCard{{Path: folder + "/notes.md"}}}}, nil
	}}
	for _, c := range []struct{ cwd, words string }{{cwd: link, words: "."}, {cwd: root, words: "link"}, {cwd: root, words: "./link/"}} {
		card, err := editor.selectFile(t.Context(), c.cwd, c.words)
		if err != nil || card.Path != folder+"/notes.md" {
			t.Errorf("%s in %s opened %v, %v", c.words, c.cwd, card, err)
		}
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

// A copy goes to a folder whose file system has no hard links, as a memory stick's often has none. It replaces no file
// there either, and leaves nothing beside it.
func TestUrOpenExportWithoutHardLinks(t *testing.T) {
	link := urFileLink
	t.Cleanup(func() { urFileLink = link })
	urFileLink = func(old, name string) error {
		return &os.LinkError{Op: "link", Old: old, New: name, Err: errors.ErrUnsupported}
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "123.md")
	if err := urFileWriteExport(target, []byte("first"), nil); err != nil {
		t.Fatal(err)
	}
	if err := urFileWriteExport(target, []byte("second"), nil); !errors.Is(err, os.ErrExist) {
		t.Errorf("a second copy answered %v", err)
	}
	if holds, err := os.ReadFile(target); err != nil || string(holds) != "first" {
		t.Errorf("the copy holds %q, %v", holds, err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("the folder holds %v, %v", entries, err)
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

// Oversized input must not leak its trailing keys into the prompt.
func TestUrOpenPasteConsumesRejectedInput(t *testing.T) {
	reader := bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 500)+"\x13\x04/open other\n"+urHarnessPasteEnd+"Y"), 16)
	if _, err := urFilePaste(reader, 3); !errors.Is(err, sidecar.ErrFileEditorReadOnly) {
		t.Fatalf("oversize paste %v", err)
	}
	if next, err := reader.ReadByte(); err != nil || next != 'Y' {
		t.Fatalf("paste consumed the wrong interval %q %v", next, err)
	}
}

// A clean viewer tracks new versions, retaining its cursor. Unsaved
// edits and a waiting agent must never trigger a second open.
func TestUrOpenRefresh(t *testing.T) {
	selection := sidecar.FileOpenArgs{AgentId: "agent", Path: "notes.md"}
	editor := &urFileEditor{selection: selection, opened: &sidecar.FileEditorResult{SessionId: "old", Path: "notes.md", Version: "one", State: "opened"}}
	view := &urFileView{text: []rune("first"), cursor: 2}
	opens := 0
	left := ""
	editor.call = func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		answer := &sidecar.FileEditorAnswer{}
		switch method {
		case "files.status":
			answer.Editor = &sidecar.FileEditorResult{SessionId: args.SessionId, Path: "notes.md", State: "changed", Waiter: "agent"}
		case "files.open":
			if args.FileOpenArgs != selection {
				t.Fatal("changed scope")
			}
			opens++
			answer.Editor = &sidecar.FileEditorResult{SessionId: "second", Path: "notes.md", Version: "two", State: "opened", Text: "second"}
		case "files.leave":
			left = args.SessionId
		default:
			t.Fatalf("unexpected %s", method)
		}
		return answer, nil
	}
	editor.refresh(t.Context(), view)
	if left != "old" || opens != 1 || string(view.text) != "second" || view.cursor != 2 || editor.opened.SessionId != "second" {
		t.Fatal("clean change failed")
	}
	view.edited = true
	view.text = []rune("mine")
	editor.refresh(t.Context(), view)
	if opens != 1 || string(view.text) != "mine" || !strings.Contains(view.frame(80, 8, "notes.md"), "agent wants to change this file") {
		t.Fatal("lost draft or waiter")
	}
}

// The agent hold starts on the first edit, before the periodic checkpoint.
func TestUrOpenImmediateHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var calls []string
		editor := &urFileEditor{opened: &sidecar.FileEditorResult{SessionId: "id"}, call: func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
			if method != "files.draft" || args.SessionId != "id" {
				return nil, errors.New("unexpected method")
			}
			calls = append(calls, args.Text)
			return &sidecar.FileEditorAnswer{}, nil
		}}
		checkpoints := editor.checkpoints(t.Context())
		checkpoints.updates <- "first"
		synctest.Wait()
		if len(calls) != 1 || calls[0] != "first" {
			t.Errorf("first edit did not establish hold: %v", calls)
		}
		checkpoints.updates <- "second"
		close(checkpoints.updates)
		if err := <-checkpoints.done; err != nil || len(calls) != 2 || calls[1] != "second" {
			t.Fatalf("lost final text %v %v", calls, err)
		}
	})
}

// Script only the prompt for an independent attached version.
type testUrDisplacedTty struct {
	urTty
	output  strings.Builder
	choice  string
	prompts int
}

// Capture terminal output without executing an editor.
func (self *testUrDisplacedTty) Write(data []byte) (int, error) {
	return self.output.Write(data)
}

// Count each explicit consent request.
func (self *testUrDisplacedTty) readLine() (string, error) {
	self.prompts++
	return self.choice, nil
}

// The console's card of a lone match says why the file was found, as each line of a list does, and nothing where nobody
// said. Any answer but Enter leaves the file closed.
func TestUrOpenCardSaysWhy(t *testing.T) {
	const why = "you called it \"the Q3 budget notes\" on Dec 3, in call-notes"
	for _, c := range []struct{ why, said string }{{why: why, said: "Changed by call-notes\n" + why + "\nRent.\n"}, {said: "Changed by call-notes\nRent.\n"}} {
		tty := &testUrDisplacedTty{choice: "n"}
		editor := &urFileEditor{tty: tty, call: func(context.Context, string, *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
			return nil, errors.New("a file nobody opened was asked for")
		}}
		card := &sidecar.FileCard{Name: "2026-q3.md", Path: "ur://acme/finance/2026-q3.md", Location: "acme", ChangedBy: sidecar.FileChangedByAgent, Writer: "call-notes", Preview: "Rent.", Why: c.why}
		if err := editor.openCard(t.Context(), nil, card, sidecar.FileOpenArgs{}, true); err != nil {
			t.Fatal(err)
		}
		if shown := tty.output.String(); !strings.Contains(shown, c.said) || tty.prompts != 1 {
			t.Errorf("the card shows %q, asked %d times", shown, tty.prompts)
		}
	}
}

// No editor takes an image or an archive, so its card has Export in the place of Open (DESIGN-COMPUTE 39.14): at the
// prompt after Enter, and at once for `ur open`, whose words chose it. The file leaves whole, by the person's own path.
// Text in another encoding still opens in ur's own viewer, which has Export too.
func TestUrOpenCardExportsWhatNoEditorTakes(t *testing.T) {
	const image = "\x89PNG\r\n\x1a\npicture"
	for _, c := range []struct {
		confirm bool
		choice  string
		viewed  bool
		asked   []string
		methods []string
	}{
		{confirm: true, asked: []string{"Can't be edited here yet\n", "Export pictures/map.png? [Enter to export, Esc to the prompt] "},
			methods: []string{"files.open", "files.export", "files.disclose", "files.leave"}},
		{asked: []string{"map.png  Can't be edited here yet\n"}, methods: []string{"files.open", "files.export", "files.disclose", "files.leave"}},
		{confirm: true, choice: "n", asked: []string{"Export pictures/map.png? "}},
		{confirm: true, viewed: true, asked: []string{"Open pictures/map.png? "}, methods: []string{"files.open", "files.leave"}},
	} {
		t.Chdir(t.TempDir())
		target, err := filepath.Abs("map.png")
		if err != nil {
			t.Fatal(err)
		}
		tty, methods := &testUrDisplacedTty{choice: c.choice}, []string{}
		editor := &urFileEditor{tty: tty, call: func(_ context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
			methods = append(methods, method)
			switch {
			case method == "files.open" && args.HandOver != c.viewed && args.DraftId == "" && args.Path == "pictures/map.png":
				return &sidecar.FileEditorAnswer{Editor: &sidecar.FileEditorResult{SessionId: "image", Path: args.Path, ReadOnly: "Can't be edited here yet"}}, nil
			case method == "files.export" && args.SessionId == "image":
				return &sidecar.FileEditorAnswer{Export: &sidecar.FileExportData{Name: "map.png", Ticket: "ticket", Content: []byte(image)}}, nil
			case method == "files.disclose" && args.Ticket == "ticket" && args.Destination != nil && args.Destination.Kind == "folder",
				method == "files.leave" && args.SessionId == "image":
				return &sidecar.FileEditorAnswer{}, nil
			}
			return nil, fmt.Errorf("%s was called with %+v", method, args)
		}}
		card := &sidecar.FileCard{Name: "map.png", Path: "pictures/map.png", Kind: "image/png", ReadOnly: "Can't be edited here yet", HandOver: true}
		if c.viewed {
			card.Kind = ""
		}
		editorOf := func(name string) string { return map[string]string{"EDITOR": "an-editor-that-must-not-start"}[name] }
		// ur's own viewer needs a terminal of its own, which this one is not
		if err := editor.openCard(t.Context(), editorOf, card, sidecar.FileOpenArgs{Path: card.Path}, c.confirm); (err != nil) != c.viewed {
			t.Fatal(err)
		}
		shown, want, exported := tty.output.String(), c.asked, c.methods != nil && !c.viewed
		if exported {
			want = append(want, sidecar.FileExportWarning+"\nExport to ["+target+"] ", "Exported to "+target+"\n")
		}
		for _, text := range want {
			if !strings.Contains(shown, text) {
				t.Errorf("the terminal shows %q without %q", shown, text)
			}
		}
		if !slices.Equal(methods, c.methods) {
			t.Errorf("the daemon was asked %q, want %q", methods, c.methods)
		}
		if held, err := os.ReadFile(target); exported && (err != nil || string(held) != image) || !exported && !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the folder's copy holds %q: %v", held, err)
		}
	}
}

// Absolute mounted files and relative agent workspaces are eligible in
// place. A draft, remote host or changed path must never launch there.
func TestUrOpenInPlace(t *testing.T) {
	name := filepath.ToSlash(filepath.Join(t.TempDir(), "notes", "one.md"))
	editor := &urFileEditor{opened: &sidecar.FileEditorResult{State: "opened", Path: name}}
	if !editor.inPlace("") || !editor.inPlace(name) || editor.inPlace(name+".else") {
		t.Fatal("mounted path selection")
	}
	editor.opened.Path = "notes/one.md"
	if editor.inPlace("") {
		t.Fatal("unscoped relative path")
	}
	editor.selection.AgentId = "writer"
	if !editor.inPlace("") || !editor.inPlace(name) || editor.inPlace(name+".else") || editor.inPlace("notes/one.md") {
		t.Fatal("workspace path selection")
	}
	// a folder's file opened from a session keeps its one path
	editor.opened.Path = name
	if !editor.inPlace("") || !editor.inPlace(name) || editor.inPlace(name+".else") {
		t.Fatal("mounted path selection in a session")
	}
	editor.opened.Path = "notes/one.md"
	editor.host = "remote"
	if editor.inPlace(name) {
		t.Fatal("remote selected in place")
	}
	editor.host = ""
	editor.opened.State = "draft"
	if editor.inPlace(name) {
		t.Fatal("draft selected in place")
	}
	editor.opened.State = "opened"
	editor.opened.Path = "notes/../one.md"
	if editor.inPlace("") {
		t.Fatal("unclean path")
	}
}

// The default leaves the saved file alone. Only the explicit draft
// gesture dispatches a command, never for an incomplete version.
func TestUrOpenDisplaced(t *testing.T) {
	tty := &testUrDisplacedTty{}
	editor := &urFileEditor{tty: tty, opened: &sidecar.FileEditorResult{SessionId: "one"}}
	calls := 0
	editor.call = func(ctx context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		calls++
		if method != "files.draft" || args.SessionId != "one" || args.Text != "attached" {
			t.Fatal("unexpected recovery action")
		}
		return &sidecar.FileEditorAnswer{}, nil
	}
	result := &sidecar.FileEditorResult{State: "external_conflict", Text: "attached"}
	if err := editor.displaced(t.Context(), result); err != nil || calls != 0 || tty.prompts != 1 {
		t.Fatal("default made a draft")
	}
	tty.choice = "d"
	if err := editor.displaced(t.Context(), result); err != nil || calls != 1 || tty.prompts != 2 {
		t.Fatal("explicit draft was lost")
	}
	result.ReadOnly, result.Text = "See file history", "withheld"
	if err := editor.displaced(t.Context(), result); err != nil || calls != 1 || tty.prompts != 2 || strings.Contains(tty.output.String(), "withheld") {
		t.Fatal("unsafe recovery")
	}
}

// A save that conflicts says who changed the file meanwhile, and calls the person's own change what a merge calls it: the
// device's, or theirs, and never "while you edited by you".
func TestUrFileConflicted(t *testing.T) {
	for _, one := range []struct{ by, writer, device, want string }{
		{sidecar.FileChangedByYou, "", "", "Changed while you edited · your change"},
		{sidecar.FileChangedByYou, "", "dana-laptop", "Changed while you edited · dana-laptop's change"},
		{sidecar.FileChangedByAgent, "Codex", "Laptop", "Changed while you edited by Codex on Laptop"},
		{sidecar.FileChangedByPerson, "Sam", "", "Changed while you edited by Sam"},
		{"", "", "", "Changed while you edited"},
	} {
		result := &sidecar.FileEditorResult{Path: "notes/one.md", Text: "theirs", ChangedBy: one.by, Writer: one.writer, WriterDevice: one.device}
		if got := urFileConflicted(result); got != one.want {
			t.Errorf("%+v: %q", one, got)
		}
		if frame := (&urConsoleConflict{}).frame(result, 100, 20); !strings.Contains(frame, one.want+" · notes/one.md") {
			t.Errorf("%+v: the console shows %q", one, frame)
		}
		tty := &testUrDisplacedTty{}
		editor := &urFileEditor{tty: tty, opened: &sidecar.FileEditorResult{SessionId: "one"}, call: func(context.Context, string, *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
			conflict := *result
			conflict.State = "conflict"
			return &sidecar.FileEditorAnswer{Editor: &conflict}, nil
		}}
		if err := editor.save(t.Context(), "mine", ""); err != nil {
			t.Fatal(err)
		}
		if shown := tty.output.String(); !strings.HasPrefix(shown, one.want+"\ntheirs\n") || tty.prompts != 1 {
			t.Errorf("%+v: the shell shows %q, and asks %d times", one, shown, tty.prompts)
		}
	}
}

// The line says what is known of who changed a file, and nothing where nothing is.
func TestUrFileChanged(t *testing.T) {
	for _, one := range []struct{ when, by, writer, device, want string }{
		{"today", sidecar.FileChangedByAgent, "Codex", "Laptop", "Changed today by Codex on Laptop"},
		{"today", sidecar.FileChangedByPerson, "Sam", "", "Changed today by Sam"},
		{"today", sidecar.FileChangedByYou, "", "Phone", "Changed today by you on Phone"},
		{"today", "", "0191b2-an-id", "Phone", "Changed today"},
		{"", sidecar.FileChangedByYou, "", "", "Changed by you"},
		{"", "", "", "", ""},
	} {
		if got := urFileChanged(one.when, one.by, one.writer, one.device); got != one.want {
			t.Errorf("%+v: %q", one, got)
		}
	}
}

// The line that ends an edit names the file, its version and what changed. An editor that came back at once with the
// file unchanged is named as the likely reason, and the console keeps the line for its own screen.
func TestUrOpenReport(t *testing.T) {
	saved := &sidecar.FileEditorResult{State: "saved", Path: "ur://dana/notes/notes/123.md", Name: "notes/123.md", VersionNumber: 14, AddedCount: 1, RemovedCount: 1}
	unchanged := &sidecar.FileEditorResult{State: "unchanged", Path: "notes/123.md"}
	for _, c := range []struct {
		result  *sidecar.FileEditorResult
		elapsed time.Duration
		line    string
	}{
		{result: saved, elapsed: time.Minute, line: "Saved notes/123.md · version 14 · +1 −1"},
		{result: unchanged, elapsed: time.Minute, line: "notes/123.md is unchanged"},
		{result: unchanged, elapsed: time.Millisecond, line: "Your editor returned at once: a graphical one needs to wait, as `code --wait` does"},
	} {
		tty := &testTty{}
		editor := &urFileEditor{tty: tty}
		editor.report(c.result, c.elapsed)
		if tty.written.String() != c.line+"\n" || editor.said != c.line {
			t.Errorf("the shell shows %q, want %q", tty.written.String(), c.line)
		}
		tty = &testTty{}
		editor = &urFileEditor{tty: tty, console: true}
		editor.report(c.result, c.elapsed)
		if tty.written.Len() != 0 || editor.said != c.line {
			t.Errorf("the console was given %q and printed %q", editor.said, tty.written.String())
		}
	}
}

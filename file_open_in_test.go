//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// What a file's card says beside its text (DESIGN-COMPUTE §39.14): Share and Export for a file the editor can't take,
// and which of the person's own editors has the file.
package sidecar

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

// The editor's sessions of core, attached as "demo" too, so that a card comes over the link as another device draws it.
func testFileCardHost(t *testing.T, name string, content []byte) (*Sidecar, string, func(host string) *FileCard, func(method string, args *FileEditorCall) (*FileEditorAnswer, error)) {
	t.Helper()
	core, workspace, agentId := testFileEditorHost(t)
	if _, err := workspace.WriteFile(name, content); err != nil {
		t.Fatal(err)
	}
	caller, receiver, _ := newTestHarnessRpcSession(t, testHarnessPersonHeader(), HarnessRpcModeSession, DefaultHarnessSettings())
	detach, err := core.AttachFileSession("demo", &testFileSessionLink{caller: caller, receiver: receiver, handle: core.FileSessionHandler(agentId)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(detach)
	call := func(method string, args *FileEditorCall) (*FileEditorAnswer, error) {
		if args.SessionId == "" && args.Host == "" {
			args.AgentId = agentId.String()
		}
		return core.FileEditorCall(t.Context(), method, args)
	}
	card := func(host string) *FileCard {
		t.Helper()
		answer, err := call("files.card", &FileEditorCall{FileOpenArgs: FileOpenArgs{Host: host, Path: name}})
		if err != nil || len(answer.Card.Cards) != 1 {
			t.Fatalf("the card of %s at %q: %+v, %v", name, host, answer, err)
		}
		return answer.Card.Cards[0]
	}
	return core, agentId.String(), card, call
}

// OPEN-10. A file the editor can't take has no editor, and is handed over whole from its card, here and at another host;
// no draft or save of it is taken. A file the editor takes is opened in it instead.
func TestFileCardHandsOverWhatTheEditorCannotTake(t *testing.T) {
	image := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
	const name = "chart.png"
	core, _, card, call := testFileCardHost(t, name, image)
	for _, host := range []string{"", "demo"} {
		if shown := card(host); !shown.HandOver || shown.Kind != "image/png" || shown.Preview != "" || shown.ReadOnly == "" || shown.Size != uint64(len(image)) {
			t.Fatalf("the image's card at %q is %+v", host, shown)
		}
		if _, err := call("files.open", &FileEditorCall{FileOpenArgs: FileOpenArgs{Host: host, Path: name}}); !errors.Is(err, ErrFileEditorReadOnly) {
			t.Fatalf("the editor took the image at %q: %v", host, err)
		}
		answer, err := call("files.open", &FileEditorCall{FileOpenArgs: FileOpenArgs{Host: host, Path: name, HandOver: true}})
		if err != nil || answer.Editor.SessionId == "" || answer.Editor.Text != "" || answer.Editor.ReadOnly == "" {
			t.Fatalf("the hand-over at %q answered %+v, %v", host, answer.Editor, err)
		}
		sessionId := answer.Editor.SessionId
		if _, err := call("files.draft", &FileEditorCall{SessionId: sessionId, Text: "words"}); err == nil {
			t.Errorf("a draft of the image at %q was taken", host)
		}
		if saved, err := call("files.save", &FileEditorCall{SessionId: sessionId, Text: "words"}); err == nil {
			t.Errorf("a save over the image at %q answered %+v", host, saved.Editor)
		}
		if editor, err := core.editor(sessionId); err != nil || !bytes.Equal(editor.session.base.data, image) {
			t.Errorf("the hand-over at %q doesn't hold the image: %v", host, err)
		}
		if _, err := call("files.leave", &FileEditorCall{SessionId: sessionId}); err != nil {
			t.Error(err)
		}
	}
	if _, err := call("files.open", &FileEditorCall{FileOpenArgs: FileOpenArgs{Path: "notes.md", HandOver: true}}); !errors.Is(err, ErrFileVersionChanged) {
		t.Errorf("a file the editor takes was handed over: %v", err)
	}
}

// OPEN-5. A device whose apps show pictures and other files without text in a form of their own still tells a terminal
// that it can't, and why, on the card and in what it opens, for its own files and for another host's.
func TestFileCardSaysAtATerminalWhatOnlyAnAppShows(t *testing.T) {
	const name = "letter.txt"
	core, _, card, call := testFileCardHost(t, name, []byte("Dear Ines\x00\xff"))
	core.settings.FileDocuments = testFileDocuments{}
	for _, host := range []string{"", "demo"} {
		if shown := card(host); shown.ReadOnly != fileNotUtf8Reason || !shown.HandOver || shown.Preview != "" {
			t.Errorf("a terminal's card at %q is %+v", host, shown)
		}
		selection := FileOpenArgs{Host: host, Path: name}
		answer, err := call("files.open", &FileEditorCall{FileOpenArgs: selection})
		if err != nil || answer.Editor.ReadOnly != fileNotUtf8Reason || answer.Editor.Text != "" || answer.Editor.Content != nil {
			t.Fatalf("a terminal opened it at %q as %+v, %v", host, answer, err)
		}
		if _, err := call("files.leave", &FileEditorCall{SessionId: answer.Editor.SessionId}); err != nil {
			t.Error(err)
		}
		// an app's own editor takes it, with its facts
		answer, err = call("files.card", &FileEditorCall{FileOpenArgs: selection, Documents: true})
		if err != nil || len(answer.Card.Cards) != 1 || answer.Card.Cards[0].ReadOnly != "" || answer.Card.Cards[0].HandOver {
			t.Fatalf("an app's card at %q is %+v, %v", host, answer, err)
		}
	}
}

// The person's own editor stands on the file's card from when a terminal gives it the file until it returns, or until
// the terminal ended without a word: on this device's card and on the one a device drawn over the link gets.
func TestFileCardNamesTheEditorThatHasTheFile(t *testing.T) {
	const name = "notes.md"
	core, agentId, card, _ := testFileCardHost(t, name, []byte("before"))
	settings := DefaultFileEditorSettings()
	names := func() []string { return []string{card("").OpenIn, card("demo").OpenIn} }
	if shown := names(); !slices.Equal(shown, []string{"", ""}) {
		t.Fatalf("a file no editor has says %q", shown)
	}
	target, err := core.fileTarget(agentId, name, settings)
	if err != nil {
		t.Fatal(err)
	}
	revision, err := target.read(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	identity, ok := fileLinkIdentity(revision.link)
	if !ok {
		t.Fatal("the file has no identity")
	}
	if card("").HandOver {
		t.Error("a file the editor takes has Share and Export on its card")
	}
	editor := &fileOpenSession{device: core.Identity().SidecarId, file: identity, name: name, store: &fileOpenStore{}, session: &fileEditorSession{settings: settings}}
	core.editors().sessions["editor"] = editor
	gone := false
	core.fileOpenedIn("editor", "/opt/tools/vim", func() bool { return gone })
	for _, host := range []string{"", "demo"} {
		shown := card(host)
		if shown.OpenIn != "vim" || shown.OpenOn == "" || host != "" && shown.OpenOn != host {
			t.Errorf("the card at %q says open in %q on %q", host, shown.OpenIn, shown.OpenOn)
		}
	}
	gone = true
	if shown := names(); !slices.Equal(shown, []string{"", ""}) {
		t.Errorf("a terminal that ended leaves %q", shown)
	}
	gone = false
	core.editors().openIn(editor, "", nil)
	if shown := names(); !slices.Equal(shown, []string{"", ""}) {
		t.Errorf("an editor that returned leaves %q", shown)
	}
}

// Only the editor's program is told, in one short line, whatever a terminal or a host claims.
func TestFileOpenInName(t *testing.T) {
	settings := DefaultFileEditorSettings()
	settings.OpenInByteCount = 8
	for claimed, want := range map[string]string{"vim": "vim", "/opt/tools/vim": "vim", `C:\tools\edit`: "edit", "a\nb": "a b", "": "", "/": "",
		"longer than that": "longer t"} {
		if name := fileOpenInName(claimed, settings); name != want {
			t.Errorf("%q is shown as %q, not %q", claimed, name, want)
		}
	}
}

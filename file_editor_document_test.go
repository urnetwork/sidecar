//go:build !ios_extension && !sidecar_http && !js

// The editor's sessions for files that aren't text, over a kind of file that is easy to read: "PK:" and lines, whose
// steps are ["line", ...] to add. A step "stop" can't be made, and "both" changes what the other side changed too.
package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"testing"
)

type testFileDocuments struct{}

func (self testFileDocuments) KindOf(name string, content []byte) string {
	switch {
	case bytes.HasPrefix(content, []byte("PK:")):
		return FileKindWorkbook
	case bytes.HasPrefix(content, []byte("IMG:")):
		return FileKindPicture
	case bytes.Contains(content, []byte{0}):
		return FileKindOther
	case path.Ext(name) == ".md":
		return FileKindMarkdown
	}
	return FileKindText
}

func (self testFileDocuments) Apply(name string, content []byte, steps []byte) ([]byte, error) {
	var lines []string
	if err := json.Unmarshal(steps, &lines); err != nil {
		return nil, err
	}
	for _, line := range lines {
		if line == "stop" {
			return nil, errors.New("this step can't be made")
		}
		content = append(bytes.Clone(content), line+"\n"...)
	}
	return content, nil
}

func (self testFileDocuments) Merge(name string, base []byte, steps []byte, theirs []byte) ([]byte, bool) {
	if bytes.Contains(steps, []byte("both")) || !bytes.HasPrefix(theirs, base) {
		return nil, false
	}
	merged, err := self.Apply(name, theirs, steps)
	return merged, err == nil
}

func (self testFileDocuments) Text(name string, content []byte) (string, bool, error) {
	text, ok := strings.CutPrefix(string(content), "PK:")
	return text, ok, nil
}

func (self testFileDocuments) WithText(name string, content []byte, text string) ([]byte, error) {
	if strings.Contains(text, "stop") {
		return nil, errors.New("line 1 can't be changed")
	}
	return []byte("PK:" + text), nil
}

func (self testFileDocuments) WithoutLocation(content []byte) ([]byte, bool) {
	out := bytes.ReplaceAll(content, []byte("AT-HOME"), nil)
	return out, len(out) < len(content)
}

func testDocumentStore(name string, content string) *testFileEditorStore {
	return &testFileEditorStore{version: &fileEditorVersion{path: name, token: "1", data: []byte(content)}}
}

func (self *testFileEditorStore) openDocument() *fileEditorSession {
	session := self.open()
	session.settings.Documents = testFileDocuments{}
	session.resume(session.base, self.edit, self.waiting)
	return session
}

// A save of steps that got through without an answer isn't made twice, and the steps made since aren't in conflict with
// the person's own save.
func TestFileDocumentSaveWithoutAnAnswer(t *testing.T) {
	steps := func(lines string) *fileEditorChange { return &fileEditorChange{steps: []byte(lines)} }
	for _, next := range []string{"retry", "restart", "save", "more", "twice", "theirs"} {
		store := testDocumentStore("a.xlsx", "PK:one\n")
		session := store.openDocument()
		store.unanswered = true
		if view, err := session.saveChange(t.Context(), steps(`["two"]`), ""); err != nil || view.State != "waiting" || store.saved != 1 {
			t.Fatalf("%s: a save without an answer: %+v, %v", next, view, err)
		}
		store.unanswered = false
		var view *FileEditorResult
		var err error
		text, settled, state := "PK:one\ntwo\n", []string{"1 to saved"}, "saved"
		switch next {
		case "retry":
			view, err = session.retry(t.Context())
		case "restart":
			view, err = store.openDocument().retry(t.Context())
		case "save":
			view, err = session.saveChange(t.Context(), steps(`["two"]`), "")
		case "more":
			text = "PK:one\ntwo\nthree\n"
			view, err = session.saveChange(t.Context(), steps(`["two","three"]`), "")
		case "twice":
			store.unanswered = true
			if view, err := session.saveChange(t.Context(), steps(`["two","three"]`), ""); err != nil || view.State != "waiting" {
				t.Fatalf("a second save without an answer: %+v, %v", view, err)
			}
			store.unanswered = false
			text, settled = "PK:one\ntwo\nthree\nfour\n", append(settled, "saved to saved 2")
			view, err = session.saveChange(t.Context(), steps(`["two","three","four"]`), "")
		case "theirs":
			// somebody else saved after it, in another place
			store.version = &fileEditorVersion{path: "a.xlsx", token: "4", data: []byte("PK:one\nhers\n")}
			text, settled, state = "PK:one\nhers\ntwo\n", nil, "merged"
			view, err = session.saveChange(t.Context(), steps(`["two"]`), "")
		}
		if err != nil || view.State != state || string(store.version.data) != text || string(view.Content) != text || !slices.Equal(store.settled, settled) || store.edit != nil {
			t.Fatalf("%s: %+v, %v, saved %d times as %q, recorded %q", next, view, err, store.saved, store.version.data, store.settled)
		}
		if view.RemovedCount != 0 || view.AddedCount == 0 {
			t.Errorf("%s: the save counts %d and %d lines", next, view.AddedCount, view.RemovedCount)
		}
	}
}

func TestFileDocumentStepsAreTheDraft(t *testing.T) {
	store := testDocumentStore("a.xlsx", "PK:one\n")
	session := store.openDocument()
	if err := session.draftChange(t.Context(), &fileEditorChange{steps: []byte(`["two"]`)}); err != nil || string(store.edit) != `["two"]` || store.saved != 0 {
		t.Fatalf("the draft is %q, %v", store.edit, err)
	}
	// opened again on another device: the file as it was, and the steps
	again := store.openDocument()
	opened := again.result("draft", again.base, again.mine)
	if opened.Kind != FileKindWorkbook || string(opened.Content) != "PK:one\n" || string(opened.Steps) != `["two"]` || opened.Edited != nil || opened.Text != "" {
		t.Fatalf("the draft opens as %+v", opened)
	}
	saved, err := again.saveChange(t.Context(), &fileEditorChange{steps: []byte(`["two","three"]`)}, "")
	if err != nil || saved.State != "saved" || string(store.version.data) != "PK:one\ntwo\nthree\n" || string(saved.Content) != "PK:one\ntwo\nthree\n" || saved.Steps != nil || store.edit != nil {
		t.Fatalf("saved %+v as %q, %v", saved, store.version.data, err)
	}
	for _, change := range []*fileEditorChange{{text: "words"}, {steps: []byte("words")}, {steps: []byte(`["stop"]`)}, {steps: []byte("[\"\xff\"]")}} {
		if _, err := store.openDocument().saveChange(t.Context(), change, ""); err == nil || store.saved != 1 {
			t.Fatalf("%+v was saved", change)
		}
	}
	if err := session.draftChange(t.Context(), &fileEditorChange{content: make([]byte, fileDocumentByteCount+1)}); err == nil {
		t.Fatal("a draft holds a file past the limit")
	}
}

// What another app left goes whole, and a draft of it opens as that.
func TestFileDocumentFromAnotherApp(t *testing.T) {
	store := testDocumentStore("a.xlsx", "PK:one\n")
	if err := store.openDocument().draftChange(t.Context(), &fileEditorChange{content: []byte("PK:another\n")}); err != nil {
		t.Fatal(err)
	}
	again := store.openDocument()
	if opened := again.result("draft", again.base, again.mine); string(opened.Edited) != "PK:another\n" || opened.Steps != nil || string(opened.Content) != "PK:one\n" {
		t.Fatalf("the draft opens as %+v", opened)
	}
	if _, err := again.saveChange(t.Context(), &fileEditorChange{content: []byte("PK:another\n")}, ""); err != nil || string(store.version.data) != "PK:another\n" {
		t.Fatalf("saved %q, %v", store.version.data, err)
	}
	// a file that only other apps change
	store = testDocumentStore("a.bin", "x\x00y")
	if _, err := store.openDocument().saveChange(t.Context(), &fileEditorChange{content: []byte("x\x00z")}, ""); err != nil || string(store.version.data) != "x\x00z" {
		t.Fatalf("saved %q, %v", store.version.data, err)
	}
}

func TestFileDocumentTwoPeople(t *testing.T) {
	store := testDocumentStore("a.xlsx", "PK:one\n")
	session := store.openDocument()
	store.version = &fileEditorVersion{path: "a.xlsx", token: "2", data: []byte("PK:one\ntheirs\n")}
	merged, err := session.saveChange(t.Context(), &fileEditorChange{steps: []byte(`["mine"]`)}, "")
	if err != nil || merged.State != "merged" || string(store.version.data) != "PK:one\ntheirs\nmine\n" || string(merged.Content) != string(store.version.data) {
		t.Fatalf("merged %+v as %q, %v", merged, store.version.data, err)
	}
	for _, change := range []*fileEditorChange{{steps: []byte(`["both"]`)}, {content: []byte("PK:one\nboth\n")}} {
		for choice, want := range map[string]string{"mine": "PK:one\nboth\n", "theirs": "PK:one\ntheirs\n", "copy": "PK:one\nboth\n"} {
			store := testDocumentStore("a.xlsx", "PK:one\n")
			session := store.openDocument()
			store.version = &fileEditorVersion{path: "a.xlsx", token: "2", data: []byte("PK:one\ntheirs\n")}
			conflict, err := session.saveChange(t.Context(), change, "")
			if err != nil || conflict.State != "conflict" || store.saved != 0 || conflict.Text != "" || string(conflict.Content) != "PK:one\ntheirs\n" {
				t.Fatalf("the conflict is %+v, %v", conflict, err)
			}
			if _, err := session.saveChange(t.Context(), &fileEditorChange{text: "joined"}, "resolve"); !errors.Is(err, ErrFileConflictChoice) {
				t.Fatalf("a workbook was joined as text: %v", err)
			}
			chosen, err := session.saveChange(t.Context(), change, choice)
			if err != nil || string(chosen.Content) != want || string(store.version.data) != want && choice != "theirs" {
				t.Fatalf("%s gives %+v, %v", choice, chosen, err)
			}
		}
	}
}

// A picture of a kind that can't be written becomes a new file beside it.
func TestFileDocumentBeside(t *testing.T) {
	store := testDocumentStore("trip/a.heic", "IMG:a")
	change := &fileEditorChange{content: []byte("IMG:edited"), name: "a (edited).jpg"}
	saved, err := store.openDocument().saveChange(t.Context(), change, "beside")
	if err != nil || saved.State != "copied" || saved.Path != "trip/a (edited).jpg" || store.version.path != saved.Path || string(saved.Content) != "IMG:edited" {
		t.Fatalf("beside %+v, %v", saved, err)
	}
	for _, name := range []string{"b.jpg", "../a (edited).jpg", "a (edited).heic", "a (edited).sh", ""} {
		store := testDocumentStore("trip/a.heic", "IMG:a")
		if _, err := store.openDocument().saveChange(t.Context(), &fileEditorChange{content: change.content, name: name}, "beside"); err == nil || store.saved != 0 {
			t.Fatalf("made %q", name)
		}
	}
	store = testDocumentStore("a.png", "IMG:a")
	if _, err := store.openDocument().saveChange(t.Context(), change, "beside"); err == nil {
		t.Fatal("a picture that can be written has another beside it")
	}
}

// A terminal gets a document's lines to read, no bytes, and why nothing can be typed: of a file without any text, that it
// isn't text.
func TestFileDocumentForTextAlone(t *testing.T) {
	store := testDocumentStore("a.xlsx", "PK:one\n")
	session := store.openDocument()
	result := session.result("opened", session.base, session.base.data)
	result.withoutDocument(session.settings)
	if result.Text != "one\n" || result.Content != nil || result.Steps != nil || result.Edited != nil || result.ReadOnly == "" {
		t.Fatalf("it gets %+v", result)
	}
	other := testDocumentStore("letter.txt", "Dear Ines\x00\xff").openDocument()
	result = other.result("opened", other.base, other.base.data)
	result.withoutDocument(other.settings)
	if result.Text != "" || result.Content != nil || result.ReadOnly != fileNotUtf8Reason {
		t.Fatalf("a file without text is %+v", result)
	}
	text := testDocumentStore("a.md", "# one\n").openDocument()
	result = text.result("opened", text.base, text.base.data)
	result.withoutDocument(text.settings)
	if result.Text != "# one\n" || result.ReadOnly != "" || result.Kind != FileKindMarkdown {
		t.Fatalf("a text is %+v", result)
	}
}

// Bytes that aren't text cross to a host whole.
func TestFileDocumentCrossesToHost(t *testing.T) {
	settings := DefaultFileEditorSettings()
	settings.Documents = testFileDocuments{}
	for _, content := range []string{"PK:\xff\x00\xfe", "PK:words"} {
		command := NewHarnessRpcCommand("one", HarnessRpcFileSave)
		fields := fileSessionSaveFields("1", []byte(content))
		fields["path"] = "a.xlsx"
		for name, value := range fields {
			if err := command.SetField(name, value); err != nil {
				t.Fatal(err)
			}
		}
		got, err := fileSessionSaveText(command, "a.xlsx", settings)
		if err != nil || string(got) != content {
			t.Fatalf("%q arrives as %q, %v", content, got, err)
		}
	}
}

// An agent reads and changes the lines of a document, and never its bytes.
func TestHarnessDocumentTools(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 1<<20)
	harness := &Harness{settings: DefaultHarnessSettings(), documents: testFileDocuments{}}
	run := func(name string, args string) (string, error) {
		tool, err := harnessToolSpecs[name].New(harness)
		if err != nil {
			t.Fatal(err)
		}
		return harnessRunFileTool(t, tool, workspace, args)
	}
	held := func(name string) string {
		data, _, err := workspace.ReadFile(name, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	for _, name := range []string{"a.xlsx", "a.txt"} {
		if _, err := workspace.WriteFile(name, []byte("PK:one\ntwo\n")); err != nil {
			t.Fatal(err)
		}
	}
	text, err := run("read", `{"path":"a.xlsx"}`)
	if err != nil || !strings.HasPrefix(text, "one\ntwo\n") || strings.Contains(text, "PK:") || !strings.Contains(text, "[Shown as lines") {
		t.Fatalf("read %q, %v", text, err)
	}
	if text, err = run("read", `{"path":"a.xlsx","offset":2,"limit":1}`); err != nil || !strings.HasPrefix(text, "two") {
		t.Fatalf("read %q, %v", text, err)
	}
	if _, err = run("edit", `{"path":"a.xlsx","edits":[{"oldText":"two","newText":"2"}]}`); err != nil || held("a.xlsx") != "PK:one\n2\n" {
		t.Fatalf("edited to %q, %v", held("a.xlsx"), err)
	}
	if _, err = run("edit", `{"path":"a.xlsx","edits":[{"oldText":"one","newText":"stop"}]}`); err == nil || !strings.Contains(err.Error(), "line 1") || held("a.xlsx") != "PK:one\n2\n" {
		t.Fatalf("a change that can't be made left %q, %v", held("a.xlsx"), err)
	}
	if _, err = run("write", `{"path":"a.xlsx","content":"new\n"}`); err != nil || held("a.xlsx") != "PK:new\n" {
		t.Fatalf("written as %q, %v", held("a.xlsx"), err)
	}
	if _, err = run("write", `{"path":"b.xlsx","content":"new\n"}`); err != nil || held("b.xlsx") != "new\n" {
		t.Fatalf("a new file is %q, %v", held("b.xlsx"), err)
	}
	// a name that says text is read as it is
	if text, err = run("read", `{"path":"a.txt"}`); err != nil || text != "PK:one\ntwo\n" {
		t.Fatalf("read %q, %v", text, err)
	}
}

// Every picture that may be made beside one is under a name that fileEditorNamesBeside gives.
func TestFilePicturesBeside(t *testing.T) {
	names := fileEditorPicturesBeside("trip/a.webp")
	if len(names) == 0 || !slices.Contains(names, "trip/a (edited).png") || !slices.Contains(names, "trip/a (edited 2).jpg") || len(fileEditorPicturesBeside("trip/a.png")) > 0 {
		t.Fatalf("beside are %q", names)
	}
}

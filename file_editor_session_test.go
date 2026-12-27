//go:build !ios_extension && !sidecar_http && !js

// The fake store enforces the same token check as a local digest or an
// EVS version. A second session simulates a restart on another device.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Every stored version is immutable.
type testFileEditorStore struct {
	version *fileEditorVersion
	base    *fileEditorVersion
	edit    []byte
	away    bool
	waiting bool
	changed bool
	saved   int
	dropped bool
	// The draft the person's other version left behind, and what was recorded as saved with no answer.
	kept    []byte
	settled []string
	// A save gets through and its answer is lost.
	unanswered bool
	// What recording a settled save fails with.
	recordErr error
}

// The kept draft is nobody's to write over.
func (self *testFileEditorStore) keep() {
	self.kept, self.edit, self.base = self.edit, nil, nil
}

// Records a save that got through.
func (self *testFileEditorStore) settle(ctx context.Context, base, saved *fileEditorVersion) error {
	if self.recordErr != nil {
		return self.recordErr
	}
	self.settled = append(self.settled, base.token+" to "+saved.token)
	return ctx.Err()
}

// A simulated host may disappear between the draft and the save.
func (self *testFileEditorStore) read(ctx context.Context, name string) (*fileEditorVersion, error) {
	if self.away {
		return nil, ErrFileHostAway
	}
	if name != self.version.path {
		return nil, ErrFileVersionChanged
	}
	return self.version, ctx.Err()
}

// Require a checkpoint even before a deliberate overwrite.
func (self *testFileEditorStore) save(ctx context.Context, base *fileEditorVersion, content []byte) (*fileEditorVersion, error) {
	if self.changed || self.base == nil || base.path == self.version.path && base.token != self.version.token {
		return nil, ErrFileVersionChanged
	}
	self.saved++
	self.version = &fileEditorVersion{path: base.path, token: "saved", data: bytes.Clone(content)}
	if 1 < self.saved {
		self.version.token = fmt.Sprintf("saved %d", self.saved)
	}
	if self.unanswered {
		return nil, ErrFileHostAway
	}
	return self.version, ctx.Err()
}

// The draft retains its original base.
func (self *testFileEditorStore) draft(ctx context.Context, base *fileEditorVersion, edit []byte, waiting bool) error {
	self.base, self.edit, self.waiting = base, bytes.Clone(edit), waiting
	return ctx.Err()
}

// Simulate the thread's finish and drop.
func (self *testFileEditorStore) finish(ctx context.Context, dropped bool) error {
	self.dropped, self.waiting = dropped, false
	if !dropped {
		self.base, self.edit = nil, nil
	}
	return ctx.Err()
}

// Opening a draft restores the exact originally opened bytes.
func (self *testFileEditorStore) open() *fileEditorSession {
	base := self.base
	if base == nil {
		base = self.version
	}
	session := &fileEditorSession{store: self, settings: DefaultFileEditorSettings()}
	session.resume(base, self.edit, self.waiting)
	return session
}

// Offline, no version is published. When the host returns the same
// merge check protects a different edit made while the host was away.
func TestFileEditorPendingSaveRestart(t *testing.T) {
	store := &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte("a\r\nanchor\r\nb")}}
	session := store.open()
	if err := session.draft(t.Context(), "A\nanchor\nb"); err != nil || store.saved != 0 || store.waiting {
		t.Fatal("autosaved", err)
	}
	if _, err := store.open().retry(t.Context()); !errors.Is(err, ErrFileConflictChoice) {
		t.Fatal("unsolicited retry")
	}
	store.away = true
	view, err := session.save(t.Context(), "A\nanchor\nb", "")
	if err != nil || view.State != "waiting" || !store.waiting || store.saved != 0 {
		t.Fatalf("pending %+v %v", view, err)
	}
	store.away = false
	store.version = &fileEditorVersion{path: "notes.md", token: "2", data: []byte("a\r\nanchor\r\nB")}
	view, err = store.open().retry(t.Context())
	if err != nil || view.State != "merged" || store.waiting || store.saved != 1 || string(store.version.data) != "A\r\nanchor\r\nB" {
		t.Fatalf("retry %+v %v", view, err)
	}
}

// The review's Finish saves the draft another device left, beside a change that does not touch it. Where the two cross,
// nothing is written and the draft stays for the person to choose.
func TestFileEditorFinishesDraft(t *testing.T) {
	store := &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte("a\nanchor\nb\n")}}
	if _, err := store.open().finish(t.Context()); !errors.Is(err, ErrFileConflictChoice) || store.saved != 0 {
		t.Fatalf("finished a file with no draft: %v", err)
	}
	if err := store.open().draft(t.Context(), "A\nanchor\nb\n"); err != nil {
		t.Fatal(err)
	}
	store.version = &fileEditorVersion{path: "notes.md", token: "2", data: []byte("c\nanchor\nb\n")}
	view, err := store.open().finish(t.Context())
	if err != nil || view.State != "conflict" || store.saved != 0 || string(store.edit) != "A\nanchor\nb\n" || store.waiting {
		t.Fatalf("crossing changes answered %+v, %v, and left the draft %q", view, err, store.edit)
	}
	store.version = &fileEditorVersion{path: "notes.md", token: "3", data: []byte("a\nanchor\nB\n")}
	view, err = store.open().finish(t.Context())
	if err != nil || view.State != "merged" || store.saved != 1 || string(store.version.data) != "A\nanchor\nB\n" || store.edit != nil {
		t.Fatalf("finish %+v %v", view, err)
	}
}

// Every conflict choice is explicit and still depends on the version
// the person just saw. Neither a second merge nor an unresolved save
// gets through after a competing change.
func TestFileEditorConflictChoices(t *testing.T) {
	for _, choice := range []string{"mine", "theirs", "copy", "resolve", "changed"} {
		store := &testFileEditorStore{version: &fileEditorVersion{path: "notes/123.md", token: "1", data: []byte("old")}}
		session := store.open()
		store.version = &fileEditorVersion{path: "notes/123.md", token: "2", data: []byte("other")}
		conflict, err := session.save(t.Context(), "mine", "")
		if err != nil || conflict.State != "conflict" || !fileEditorUnresolved(conflict.Text) || store.saved != 0 {
			t.Fatalf("conflict %+v %v", conflict, err)
		}
		if _, err := session.save(t.Context(), conflict.Text, "resolve"); !errors.Is(err, ErrFileConflictChoice) {
			t.Fatalf("unresolved %v", err)
		}
		if choice == "changed" {
			store.changed = true
			if _, err := session.save(t.Context(), "", "mine"); !errors.Is(err, ErrFileVersionChanged) || store.saved != 0 || string(store.edit) != "mine" {
				t.Fatalf("race %v", err)
			}
			continue
		}
		view, err := session.save(t.Context(), "both", choice)
		if err != nil {
			t.Fatal(choice, err)
		}
		if choice == "theirs" {
			if store.saved != 0 || view.State != "draft_kept" || view.Text != "other" || string(store.kept) != "mine" {
				t.Fatal("lost draft")
			}
			// an edit after it is a draft of its own
			if err := session.draft(t.Context(), "other, more"); err != nil || string(store.kept) != "mine" || string(store.edit) != "other, more" {
				t.Fatal("the next edit replaced the kept draft", err)
			}
			if err := session.drop(t.Context()); err != nil || !store.dropped || store.edit == nil {
				t.Fatal("unrecoverable drop", err)
			}
		} else {
			text := "mine"
			if choice == "resolve" {
				text = "both"
			}
			if store.saved != 1 || view.Text != text || store.edit != nil {
				t.Fatalf("%s %+v", choice, view)
			}
			if choice == "copy" && view.Path != "notes/123 (my copy).md" {
				t.Fatalf("copy %q", view.Path)
			}
		}
	}
}

// A save says which version it made and how many lines it added and removed, a merge against the version it merged into.
func TestFileEditorSaveCounts(t *testing.T) {
	link := &protocol.FileLink{Kind: 1, Who: 1, Where: 1, FileId: NewId().Bytes(), RepoId: NewId().Bytes(), RefId: NewId().Bytes(), Path: "notes/123.md", Version: 13}
	version := func(token, text string) *fileEditorVersion {
		return &fileEditorVersion{path: "ur://dana/notes/notes/123.md", token: token, data: []byte(text), link: link}
	}
	store := &testFileEditorStore{version: version("1", "one\ntwo\nthree\n")}
	saved, err := store.open().save(t.Context(), "one\n2\nthree\nfour\n", "")
	if err != nil || saved.State != "saved" || saved.AddedCount != 2 || saved.RemovedCount != 1 {
		t.Fatalf("saved %+v, %v", saved, err)
	}
	store = &testFileEditorStore{version: version("1", "one\ntwo\nthree\nfour\nfive\n")}
	session := store.open()
	store.version = version("2", "ONE\ntwo\nthree\nfour\nfive\n")
	store.version.writer = "build-helper"
	merged, err := session.save(t.Context(), "one\ntwo\nthree\nfour\nFIVE\n", "")
	if err != nil || merged.State != "merged" || merged.AddedCount != 1 || merged.RemovedCount != 1 || merged.Writer != "build-helper" {
		t.Fatalf("merged %+v, %v", merged, err)
	}
	result := session.result("opened", version("3", ""), nil)
	if result.Name != "notes/123.md" || result.VersionNumber != 13 {
		t.Fatalf("described %+v", result)
	}
}

// A save that got through without an answer is recorded once, by the retry of its waiting draft, by the person's next
// Save, or after a restart. It is never written again, and what they typed since goes on from it without a conflict.
func TestFileEditorSettlesASaveWithoutAnAnswer(t *testing.T) {
	const opened, first = "a\nanchor\nb\n", "A\nanchor\nb\n"
	for _, next := range []string{"retry", "restart", "save", "more", "record"} {
		store := &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte(opened)}, unanswered: true}
		session := store.open()
		view, err := session.save(t.Context(), first, "")
		if err != nil || view.State != "waiting" || store.saved != 1 || len(store.settled) != 0 {
			t.Fatalf("%s: a save without an answer: %+v, %v", next, view, err)
		}
		store.unanswered = false
		text, saves := first, 1
		switch next {
		case "retry":
			view, err = session.retry(t.Context())
		case "restart":
			view, err = store.open().retry(t.Context())
		case "save":
			view, err = session.save(t.Context(), first, "")
		case "more":
			text, saves = "AA\nanchor\nb\n", 2
			view, err = session.save(t.Context(), text, "")
		case "record":
			store.recordErr = errors.New("the record is full")
			if _, err := session.retry(t.Context()); !errors.Is(err, store.recordErr) {
				t.Fatalf("a save the record could not take: %v", err)
			}
			store.recordErr = nil
			view, err = session.retry(t.Context())
		}
		if err != nil || view.State != "saved" || view.AddedCount != 1 || view.RemovedCount != 1 || store.saved != saves || string(store.version.data) != text ||
			!slices.Equal(store.settled, []string{"1 to saved"}) || store.edit != nil {
			t.Fatalf("%s: %+v, %v, saved %d times as %q, recorded %q", next, view, err, store.saved, store.version.data, store.settled)
		}
	}
}

// A merge that got through without an answer keeps the other side's change under what the person types next, who never
// saw it.
func TestFileEditorKeepsTheirsUnderAnUnansweredMerge(t *testing.T) {
	store := &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte("a\nanchor\nb\nsecond\nc\n")}}
	session := store.open()
	store.version = &fileEditorVersion{path: "notes.md", token: "2", data: []byte("a\nanchor\nB\nsecond\nc\n")}
	store.unanswered = true
	if view, err := session.save(t.Context(), "A\nanchor\nb\nsecond\nc\n", ""); err != nil || view.State != "waiting" || store.saved != 1 {
		t.Fatalf("%+v, %v", view, err)
	}
	store.unanswered = false
	view, err := session.save(t.Context(), "A\nanchor\nb\nsecond\nC\n", "")
	if err != nil || view.State != "merged" || string(store.version.data) != "A\nanchor\nB\nsecond\nC\n" || !slices.Equal(store.settled, []string{"2 to saved"}) {
		t.Fatalf("%+v, %v, the file holds %q, recorded %q", view, err, store.version.data, store.settled)
	}
}

// Keep mine that got through without an answer is not asked again, and a file that somebody else changed meanwhile is.
func TestFileEditorSettlesAChoiceWithoutAnAnswer(t *testing.T) {
	for _, crossed := range []bool{false, true} {
		store := &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte("old")}}
		session := store.open()
		store.version = &fileEditorVersion{path: "notes.md", token: "2", data: []byte("other")}
		if view, err := session.save(t.Context(), "mine", ""); err != nil || view.State != "conflict" {
			t.Fatalf("%+v, %v", view, err)
		}
		store.unanswered = true
		if _, err := session.save(t.Context(), "", "mine"); !errors.Is(err, ErrFileHostAway) || store.saved != 1 {
			t.Fatal(err)
		}
		store.unanswered = false
		if crossed {
			store.version = &fileEditorVersion{path: "notes.md", token: "4", data: []byte("another")}
		}
		view, err := session.save(t.Context(), "", "mine")
		if crossed {
			if err != nil || view.State != "conflict" || view.Version != "4" || store.saved != 1 || len(store.settled) != 0 {
				t.Fatalf("over a version nobody showed: %+v, %v", view, err)
			}
			continue
		}
		if err != nil || view.State != "saved" || view.Text != "mine" || store.saved != 1 || !slices.Equal(store.settled, []string{"2 to saved"}) {
			t.Fatalf("%+v, %v, saved %d times, recorded %q", view, err, store.saved, store.settled)
		}
	}
}

// A file that moves past the conflict on screen is written by no choice made there. Each answers the merge with the
// version there is now, whose choice then goes through. What the person settled by hand goes on from the version they
// settled it with, so a change they kept or left out is not asked again.
func TestFileEditorShowsAConflictTheFileMovedPastAnew(t *testing.T) {
	const theirs, moved, settled = "theirs\nanchor\nb\n", "theirs\nanchor\nB\n", "both\nanchor\nb\n"
	for _, choice := range []string{"mine", "theirs", "copy", "resolve"} {
		store := &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte("a\nanchor\nb\n")}}
		session := store.open()
		store.version = &fileEditorVersion{path: "notes.md", token: "2", data: []byte(theirs)}
		if view, err := session.save(t.Context(), "mine\nanchor\nb\n", ""); err != nil || view.State != "conflict" || view.Version != "2" {
			t.Fatalf("%+v, %v", view, err)
		}
		store.version = &fileEditorVersion{path: "notes.md", token: "3", data: []byte(moved), writer: "build-helper"}
		text, kept := "", "mine\nanchor\nb\n"
		if choice == "resolve" {
			text, kept = settled, settled
		}
		view, err := session.save(t.Context(), text, choice)
		if err != nil || view.State != "conflict" || view.Version != "3" || view.Writer != "build-helper" || store.saved != 0 || store.kept != nil || string(store.edit) != kept {
			t.Fatalf("%s for a version that is gone: %+v, %v, saved %d times, draft %q", choice, view, err, store.saved, store.edit)
		}
		merged := "both\nanchor\nB\n"
		if choice != "resolve" {
			merged = "<<<<<<< Mine\nmine\n||||||| Opened\na\n=======\ntheirs\n>>>>>>> Theirs\nanchor\nB\n"
		}
		if view.Text != merged {
			t.Fatalf("%s shows %q, want %q", choice, view.Text, merged)
		}
		if choice == "resolve" {
			text = view.Text
		}
		view, err = session.save(t.Context(), text, choice)
		want := map[string]struct {
			state, path, text string
			saved             int
		}{
			"mine": {state: "saved", path: "notes.md", text: kept, saved: 1}, "theirs": {state: "draft_kept", path: "notes.md", text: moved},
			"copy": {state: "copied", path: "notes (my copy).md", text: kept, saved: 1}, "resolve": {state: "saved", path: "notes.md", text: merged, saved: 1},
		}[choice]
		if err != nil || view.State != want.state || view.Path != want.path || view.Text != want.text || store.saved != want.saved {
			t.Fatalf("%s made again: %+v, %v, saved %d times", choice, view, err, store.saved)
		}
	}
}

// Text settled by hand that got through without an answer is the person's own version, which what they type after it
// goes on from.
func TestFileEditorGoesOnFromAnUnansweredResolve(t *testing.T) {
	store := &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte("old")}}
	session := store.open()
	store.version = &fileEditorVersion{path: "notes.md", token: "2", data: []byte("other")}
	if view, err := session.save(t.Context(), "mine", ""); err != nil || view.State != "conflict" {
		t.Fatalf("%+v, %v", view, err)
	}
	store.unanswered = true
	if _, err := session.save(t.Context(), "both", "resolve"); !errors.Is(err, ErrFileHostAway) || store.saved != 1 {
		t.Fatal(err)
	}
	store.unanswered = false
	view, err := session.save(t.Context(), "both, and more", "resolve")
	if err != nil || view.State != "saved" || view.Text != "both, and more" || store.saved != 2 || !slices.Equal(store.settled, []string{"2 to saved"}) {
		t.Fatalf("%+v, %v, saved %d times, recorded %q", view, err, store.saved, store.settled)
	}
}

// Reads answer a new copy each time, as the real hosts' do.
type testFileEditorCopies struct {
	*testFileEditorStore
	over *fileEditorVersion
}

// The version, its data copied.
func (self *testFileEditorCopies) read(ctx context.Context, name string) (*fileEditorVersion, error) {
	version, err := self.testFileEditorStore.read(ctx, name)
	if err != nil {
		return nil, err
	}
	copied := *version
	copied.data = bytes.Clone(version.data)
	return &copied, nil
}

// Notes the base the save was made over.
func (self *testFileEditorCopies) save(ctx context.Context, base *fileEditorVersion, content []byte) (*fileEditorVersion, error) {
	self.over = base
	return self.testFileEditorStore.save(ctx, base, content)
}

// What a host answers a save with.
type testFileSaveTarget struct {
	fileOpenTarget
	saved *fileEditorVersion
}

// The version the test says was saved.
func (self *testFileSaveTarget) save(ctx context.Context, base *fileEditorVersion, content []byte) (*fileEditorVersion, error) {
	return self.saved, nil
}

// A page's Worker saves a file of 4 MB within 64 MiB (STORE-3), so the version read again before a save, the one read
// after it and the text the record takes are the bytes the editor holds already, wherever they say the same.
func TestFileEditorHoldsATextOnce(t *testing.T) {
	store := &testFileEditorCopies{testFileEditorStore: &testFileEditorStore{version: &fileEditorVersion{path: "notes.md", token: "1", data: []byte("a\nb\n")}}}
	session := &fileEditorSession{store: store, settings: DefaultFileEditorSettings()}
	opened := &fileEditorVersion{path: "notes.md", token: "1", data: []byte("a\nb\n")}
	session.resume(opened, nil, false)
	if view, err := session.save(t.Context(), "a\nB\n", ""); err != nil || view.State != "saved" {
		t.Fatalf("saved %+v, %v", view, err)
	}
	if &store.over.data[0] != &opened.data[0] {
		t.Error("the version read before a save is a second copy of the opened one")
	}

	core, _, _ := testFileEditorHost(t)
	edit, target := []byte("mine"), &testFileSaveTarget{saved: &fileEditorVersion{path: "notes.md", data: []byte("mine")}}
	// nothing here can record it, which comes after
	_, _ = (&fileOpenStore{fileOpenTarget: target, sidecar: core}).save(t.Context(), &fileEditorVersion{}, edit)
	if &target.saved.data[0] != &edit[0] {
		t.Error("the version read after a save is a second copy of the edit")
	}
	target.saved.data = []byte("theirs")
	_, _ = (&fileOpenStore{fileOpenTarget: target, sidecar: core}).save(t.Context(), &fileEditorVersion{}, edit)
	if string(target.saved.data) != "theirs" {
		t.Error("a file that holds something else was told as the edit")
	}

	redactor, plain := newTestRedactor(t), []byte("nothing to hide\n")
	if text, covered := recordedFileText(redactor, plain); &text[0] != &plain[0] || covered {
		t.Error("the record's text is a second copy of the file's")
	}
	token, _, _ := expandRedactTestText(t, "ghp_{alnum:36}", 12)
	secret := []byte("push " + token + "\n")
	if text, covered := recordedFileText(redactor, secret); !covered || bytes.Contains(text, []byte(token)) || string(secret) != "push "+token+"\n" {
		t.Errorf("the record's text is %q, covered %t", text, covered)
	}
}

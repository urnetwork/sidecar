//go:build !ios_extension && !sidecar_http

// The fake store enforces the same token check as a local digest or an
// EVS version. A second session simulates a restart on another device.
package sidecar

import (
	"bytes"
	"context"
	"errors"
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
	return &fileEditorSession{store: self, base: base, mine: self.edit, waiting: self.waiting, settings: DefaultFileEditorSettings()}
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
			if store.saved != 0 || view.State != "draft_kept" || view.Text != "other" || string(store.edit) != "mine" {
				t.Fatal("lost draft")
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

//go:build !ios_extension && !sidecar_http

// The review's Finish, Drop and Restore of an editor's draft, over the draft's own sealed copy.
package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Finish saves the thread's own draft. Drop discards the draft and keeps it for its window, Restore brings the same edit back, and neither touches another
// file's draft. A drop that ended before its thread closed is finished by the next one.
func TestFileDraftReviewFinishDropAndRestore(t *testing.T) {
	ctx := t.Context()
	vault := &testFileDraftVault{now: time.Unix(1700000000, 0)}
	forgotten := 0
	review := &fileDraftReview{vault: vault, clock: vault, settings: DefaultFileEditorSettings(), forget: func(Id) { forgotten++ }}
	data := []byte("old\n")
	sum := sha256.Sum256(data)
	link := &protocol.FileLink{Where: 1, Who: 1, Kind: 7, RepoId: newFileIdentity().Bytes(), RefId: newFileIdentity().Bytes(),
		FileId: newFileIdentity().Bytes(), Path: "notes/123.md", Version: 13, Sha256: sum[:]}
	base := &fileEditorVersion{path: "ur://dana.example/plans/notes/123.md", data: data, link: link, token: fileVersionToken(link)}
	draft := &fileDraftCheckpoint{vault: vault, clock: vault}
	if err := draft.write(ctx, base, link, []byte("mine\n"), true); err != nil {
		t.Fatal(err)
	}
	thread := &Thread{Id: draft.id, Kind: ThreadKindWork, What: ThreadWhatEditorDraft, Where: ThreadWhere{Paths: []string{base.path}}}
	other := thread.Clone()
	other.Where.Paths = []string{"ur://dana.example/plans/notes/124.md"}
	finished := []string{}
	review.save = func(_ context.Context, id Id, path string) error {
		if id != draft.id {
			t.Errorf("Finish saves the draft %s, want %s", id, draft.id)
		}
		finished = append(finished, path)
		return nil
	}
	if err := review.finish(ctx, other); !errors.Is(err, ErrFileDraftChanged) || len(finished) != 0 {
		t.Fatalf("a thread of another file finished the draft: %v", err)
	}
	if err := review.finish(ctx, thread); err != nil || !slices.Equal(finished, []string{base.path}) {
		t.Fatalf("finish saved %q: %v", finished, err)
	}
	if err := review.drop(ctx, other); !errors.Is(err, ErrFileDraftChanged) || !vault.filed {
		t.Fatalf("a thread of another file dropped the draft: %v", err)
	}
	if err := review.drop(ctx, thread); err != nil || vault.filed || forgotten != 1 {
		t.Fatalf("drop left the thread open %t and forgot %d saves: %v", vault.filed, forgotten, err)
	}
	if err := review.finish(ctx, thread); !errors.Is(err, ErrFileDraftChanged) || len(finished) != 1 {
		t.Fatalf("finished a dropped draft: %v", err)
	}
	vault.filed = true
	if err := review.drop(ctx, thread); err != nil || vault.filed {
		t.Fatalf("the next drop did not finish the first: %v", err)
	}
	vault.now = vault.now.Add(review.settings.RestoreDuration)
	if err := review.restore(ctx, thread); !errors.Is(err, ErrFileDraftChanged) || vault.filed {
		t.Fatalf("restored past the window: %v", err)
	}
	vault.now = vault.now.Add(-time.Second)
	if err := review.restore(ctx, thread); err != nil || !vault.filed {
		t.Fatalf("restore: %v", err)
	}
	restored := &fileDraftCheckpoint{vault: vault, clock: vault}
	held, edit, waiting, err := restored.resume(ctx, thread.Id, link, base.path, review.settings, false)
	if err != nil || string(edit) != "mine\n" || waiting || held.token != base.token {
		t.Fatalf("the restored draft holds %q, waiting %t: %v", edit, waiting, err)
	}
}

// The thread is titled by the name the person knows the file by.
func TestFileDraftName(t *testing.T) {
	for name, want := range map[string]string{
		"ur://dana.example/plans/notes/123.md":      "notes/123.md",
		"ur://dana.example/plans@main/notes/123.md": "notes/123.md",
		"/home/dana/notes/123.md":                   "/home/dana/notes/123.md",
		"notes/123.md":                              "notes/123.md",
	} {
		if got := fileDraftName(name); got != want {
			t.Errorf("%s is titled %s, want %s", name, got, want)
		}
	}
}

//go:build !ios_extension && !sidecar_http

// GIT-M13-05's status over folding collisions (DESIGN-COMPUTE §13.4's collisions row, §13.5's status row): on a file
// system faked to fold case and Unicode normalization, the side of each collision a checkout leaves unwritten is never
// reported deleted or untracked, and a change to the written side names that side alone.

package sidecar

import (
	"context"
	"slices"
	"testing"
)

// A clean checkout of a commit holding two collisions reads clean in every form, and a change to a written side is
// that path's alone, its unwritten partner unreported.
func TestStatusNeverDeletesAnUnwrittenCollisionSide(t *testing.T) {
	fileSystem := newGitFakeFileSystem(gitFakeHabits{caseFold: true, normalizationFold: true, execBit: true, symlinks: true})
	repository := gitTestInit(t, fileSystem)
	objects := repository.Objects()
	tree := gitTestTree(t, objects, []gitTestFile{
		{path: "README", mode: EvsGitModeFile, content: "upper\n"},
		{path: "readme", mode: EvsGitModeFile, content: "lower\n"},
		{path: "café.txt", mode: EvsGitModeFile, content: "composed\n"},
		{path: "café.txt", mode: EvsGitModeFile, content: "decomposed\n"},
		{path: "plain.txt", mode: EvsGitModeFile, content: "plain\n"},
	})
	commit := gitTestCommit(t, objects, tree, nil, "collide")
	if err := repository.Refs().Update(GitBranchPrefix+string(EvsMainRefName), commit, nil); err != nil {
		t.Fatal(err)
	}
	checkout := gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: tree})
	if len(checkout.Collisions) != 2 {
		t.Fatalf("the checkout found collisions %v, want two", checkout.Collisions)
	}
	status, err := repository.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.Files) != 0 || len(status.Untracked) != 0 {
		t.Fatalf("status of a clean checkout over collisions: files %+v, untracked %v", status.Files, status.Untracked)
	}
	if lines := status.ShortLines(true); !slices.Equal(lines, []string{"## " + string(EvsMainRefName)}) {
		t.Fatalf("the short form reads %q", lines)
	}
	long := status.LongLines(objects, repository.settings)
	if long[len(long)-1] != "nothing to commit, working tree clean" {
		t.Fatalf("the long form reads %q", long)
	}
	// a change to each written side is that path's alone
	for _, collision := range checkout.Collisions {
		file, err := fileSystem.Create(collision.Written, 0o644, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write([]byte("changed\n")); err != nil {
			t.Fatal(err)
		}
		if err := file.Close(); err != nil {
			t.Fatal(err)
		}
	}
	status, err = repository.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// in path order, as status lists them
	written := []string{}
	for _, collision := range checkout.Collisions {
		written = append(written, collision.Written)
	}
	slices.Sort(written)
	want := []string{}
	for _, path := range written {
		want = append(want, " M "+gitQuotePath(path))
	}
	if lines := status.ShortLines(false); !slices.Equal(lines, want) {
		t.Fatalf("after changing the written sides the short form reads %q, want %q", lines, want)
	}
}

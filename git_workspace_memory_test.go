//go:build !ios_extension && !sidecar_http

// Local and page worktrees share the editor’s cap, lifetime and names.
package sidecar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"
)

// Worktree files and metadata consume the editor's existing shared cap.
// A different file created after opening the worktree must count too.
func TestGitWorktreeCountsTowardPageCap(t *testing.T) {
	const capBytes = 64 * 1024
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: capBytes})
	tree, err := newGitMemoryWorkspace(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	repository := gitTestInit(t, tree)
	small := gitTestTree(t, repository.Objects(), []gitTestFile{{path: "document.txt", mode: EvsGitModeFile, content: "initial\n"}})
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: small})
	if content, _, err := workspace.ReadFile("repo/document.txt", capBytes); err != nil || string(content) != "initial\n" {
		t.Fatal(string(content), err)
	}
	if _, _, err := workspace.ReadFile("repo/.git/HEAD", capBytes); !errors.Is(err, ErrHarnessWorkspacePath) {
		t.Fatal("private metadata became an editor file", err)
	}
	before, err := workspace.Usage()
	if err != nil || before <= int64(len("initial\n")) {
		t.Fatal(before, err)
	}
	if _, err := workspace.WriteFile("other", make([]byte, capBytes-int(before)-len("other"))); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.Create("more", 0o600, false); !errors.Is(err, ErrGitWorkspaceFull) {
		t.Fatal(err)
	}
	activity := &gitFileActivity{agentId: NewId()}
	original := workspace.names.snapshot().paths["repo/document.txt"]
	if err := tree.rename("document.txt", "longer-document.txt", activity); !errors.Is(err, ErrGitWorkspaceFull) {
		t.Fatal(err)
	}
	current := workspace.names.snapshot()
	if len(activity.links) != 0 || original == nil || current.paths["repo/document.txt"] != original || current.paths["repo/longer-document.txt"] != nil {
		t.Fatal("over-limit rename leaked activity or changed the original")
	}
	if used, err := workspace.Usage(); err != nil || used != capBytes {
		t.Fatal(used, err)
	}
	if content, _, err := workspace.ReadFile("repo/document.txt", capBytes); err != nil || string(content) != "initial\n" {
		t.Fatal(string(content), err)
	}
	if _, err := tree.Lstat("longer-document.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

// Run the ordinary bundled porcelain locally, using the same in-memory
// workspace the page's file tools see. No remote or system git is used.
func TestGitPageWorkspaceCommitAndRestore(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: DefaultHarnessSettings().WorkspaceBrowserByteCount})
	tree, err := newGitMemoryWorkspace(workspace, "work")
	if err != nil {
		t.Fatal(err)
	}
	committer := &GitCommitter{ClientId: NewId(), Name: "writer"}
	run := func(argv ...string) *GitResult {
		t.Helper()
		result := GitRun(t.Context(), &GitRunArgs{FileSystem: tree, Dir: "work", Settings: DefaultGitSettings(), Args: argv, Committer: committer})
		if result.ExitCode != 0 {
			t.Fatalf("%v exit %d %s", argv, result.ExitCode, result.Stderr)
		}
		return result
	}
	run("init")
	if _, err := workspace.WriteFile("work/folder/note.txt", []byte("first\n")); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "initial edit")
	if !strings.Contains(run("log", "-n", "1").Stdout, "initial edit") {
		t.Fatal("missing committed edit")
	}
	if _, err := workspace.WriteFile("work/folder/note.txt", []byte("second\n")); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(run("diff").Stdout, "+second") {
		t.Fatal("editor update absent from diff")
	}
	run("restore", "folder/note.txt")
	if content, _, err := workspace.ReadFile("work/folder/note.txt", 100); err != nil || string(content) != "first\n" {
		t.Fatal(string(content), err)
	}
	if err := tree.Rename("folder", "other"); err != nil {
		t.Fatal(err)
	}
	if content, _, err := workspace.ReadFile("work/other/note.txt", 100); err != nil || string(content) != "first\n" {
		t.Fatal(string(content), err)
	}
}

// A stale writer cannot replace an editor update. Existing readers keep
// their original snapshot. Deleting the workspace invalidates all handles.
func TestGitPageWorkspaceHandleLifetime(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: 1024})
	tree, err := newGitMemoryWorkspace(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	writer, err := tree.Create("note", 0o600, true)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	if _, err := tree.Create("note", 0o600, true); !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("old")); err != nil {
		t.Fatal(err)
	}
	reader, err := tree.Open("note")
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	if _, err := workspace.WriteFile("repo/note", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte("extra")); !errors.Is(err, fs.ErrClosed) {
		t.Fatal(err)
	}
	if content, err := io.ReadAll(reader); err != nil || !bytes.Equal(content, []byte("old")) {
		t.Fatal(string(content), err)
	}
	if content, _, err := workspace.ReadFile("repo/note", 100); err != nil || string(content) != "new" {
		t.Fatal(string(content), err)
	}
	if err := workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := tree.Open("note"); !errors.Is(err, ErrHarnessWorkspaceRemoved) {
		t.Fatal(err)
	}
}

// A directory move publishes the known files together and in deterministic
// path order. A stale digest cannot be turned into a deletion receipt.
func TestGitPageWorkspaceDirectoryActivity(t *testing.T) {
	clock := newHarnessTestClock()
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{Clock: clock, CapByteCount: 64 * 1024})
	defer workspace.Remove()
	workspace.names.setDevice(NewId())
	tree, err := newGitMemoryWorkspace(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"b.md", "a.md"} {
		if _, err := workspace.WriteFile("repo/src/"+name, []byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	original := workspace.names.snapshot()
	clock.Advance(time.Minute)
	activity := &gitFileActivity{agentId: NewId()}
	if err := tree.rename("src", "dst", activity); err != nil {
		t.Fatal(err)
	}
	after := workspace.names.snapshot()
	if len(activity.links) != 2 || after.paths["repo/src"] != nil {
		t.Fatal("move was not published", activity.links)
	}
	for i, name := range []string{"a.md", "b.md"} {
		source, target := "repo/src/"+name, "repo/dst/"+name
		previous, moved := original.paths[source], after.paths[target]
		if previous == nil || moved == nil || after.paths[source] != nil || moved.file.ChangedSeconds != clock.Now().Unix() || previous.file.FileId != moved.file.FileId {
			t.Fatal("stale movement metadata", name)
		}
		link := activity.links[i]
		if link.Kind != 5 || link.Written != source || link.Path != target || !bytes.Equal(link.FileId, previous.file.FileId.Bytes()) || !bytes.Equal(link.Sha256, previous.digest) {
			t.Fatal("incorrect pre-move proof", name)
		}
	}
	workspace.names.put("repo/dst/a.md", []byte("b.md"), clock.Now())
	if err := tree.remove("dst/a.md", activity); err != nil || len(activity.links) != 2 || workspace.names.snapshot().paths["repo/dst/a.md"] != nil {
		t.Fatal("unproven digest released a link", err)
	}
}

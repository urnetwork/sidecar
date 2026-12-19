//go:build !ios_extension && !sidecar_http

// Exercise a page worktree on a real bundled Git reader and writer.
// The EVS store is entirely in memory and verifies the device's pushes.
package sidecar

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Clone from an empty signed repo and from its first update. Conflicting
// tips require a fetch and three-way merge before the second push can land.
func TestGitRoundTripOnPageLeg(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("note.txt")
	remote := "ur://page.example/id:" + writer.world.repoId.String()
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: DefaultHarnessSettings().WorkspaceBrowserByteCount})
	defer workspace.Remove()
	clone := func(name string) func(...string) *GitResult {
		t.Helper()
		tree, err := newGitMemoryWorkspace(workspace, name)
		if err != nil {
			t.Fatal(err)
		}
		committer := &GitCommitter{ClientId: evsTestId("world client"), Name: "author"}
		connect := func(ctx context.Context, target *GitRemoteUrl) (*GitEvsArgs, error) {
			if target.Network != "page.example" || target.RepoId != writer.world.repoId {
				return nil, ErrGitRemoteInvalid
			}
			return &GitEvsArgs{Evs: writer.test.client, Taint: func(ctx context.Context) error { return ctx.Err() }}, nil
		}
		run := func(argv ...string) *GitResult {
			t.Helper()
			return GitRun(t.Context(), &GitRunArgs{FileSystem: tree, Dir: name, Settings: DefaultGitSettings(), Args: argv, Committer: committer, Connect: connect})
		}
		if result := run("clone", remote); result.ExitCode != 0 {
			t.Fatalf("clone %s: %s", name, result.Stderr)
		}
		return run
	}
	checked := func(run func(...string) *GitResult, argv ...string) string {
		t.Helper()
		result := run(argv...)
		if result.ExitCode != 0 {
			t.Fatalf("%v: %s", argv, result.Stderr)
		}
		return strings.TrimSpace(result.Stdout)
	}
	update := func(name string, run func(...string) *GitResult, content string) string {
		t.Helper()
		if _, err := workspace.WriteFile(name+"/note.txt", []byte(content)); err != nil {
			t.Fatal(err)
		}
		checked(run, "add", "-A")
		checked(run, "commit", "-m", "edit by "+name)
		return checked(run, "log", "-n", "1", "--format=%H")
	}
	author := clone("author")
	update("author", author, "1\n2\n3\n4\n5\n6\n")
	checked(author, "push")
	reviewer := clone("reviewer")
	left := update("reviewer", reviewer, "first\n2\n3\n4\n5\n6\n")
	right := update("author", author, "1\n2\n3\n4\n5\nlast\n")
	checked(author, "push")
	refused := reviewer("push")
	if refused.ExitCode != 1 || !strings.Contains(refused.Stderr, "fetch first") {
		t.Fatal("stale push", refused)
	}
	checked(reviewer, "pull")
	checked(reviewer, "push")
	clone("verify")
	tree, err := newGitMemoryWorkspace(workspace, "verify")
	if err != nil {
		t.Fatal(err)
	}
	repo, err := OpenGitRepository(t.Context(), &GitOpenArgs{FileSystem: tree, Settings: DefaultGitSettings()})
	if err != nil {
		t.Fatal(err)
	}
	last, err := repo.Log(t.Context(), &GitLogArgs{MaxCount: 1})
	if err != nil || len(last) != 1 || len(last[0].Parents) != 2 || last[0].Parents[0].String() != left || last[0].Parents[1].String() != right {
		t.Fatalf("merge parents %s and %s not retained, log %v, error %v", left, right, last, err)
	}
	text, _, err := workspace.ReadFile("verify/note.txt", workspace.CapByteCount())
	if err != nil || string(text) != "first\n2\n3\n4\n5\nlast\n" {
		t.Fatal("merged content", string(text), err)
	}
	snapshot := workspace.names.snapshot()
	if row := snapshot.paths["verify/note.txt"]; row == nil || row.file.Size != uint64(len(text)) || !snapshot.gitRoots["verify"] {
		t.Fatal("verified worktree missing from the page's names")
	}
	for name := range snapshot.paths {
		if strings.Contains(name, "/.git/") || strings.HasSuffix(name, "/.git") {
			t.Fatal("private worktree metadata in names")
		}
	}
}

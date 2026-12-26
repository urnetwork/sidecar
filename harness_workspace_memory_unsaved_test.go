//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func testMemoryWork(t *testing.T, workspace *harnessMemoryWorkspace, files []string, commitCount int) *HarnessMemoryWork {
	t.Helper()
	work, err := workspace.unsavedWork(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(work.Files, files) || work.FileCount != len(files) || work.CommitCount != commitCount || work.Unread {
		t.Fatalf("not saved: %+v, want %q and %d commits", work, files, commitCount)
	}
	return work
}

// A file counts until the person has a copy of it as it is, and again once it changed.
func TestMemoryWorkIsWhatNobodyHasACopyOf(t *testing.T) {
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: DefaultHarnessSettings().WorkspaceBrowserByteCount})
	write := func(name string, text string) {
		t.Helper()
		if _, err := workspace.WriteFile(name, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	if !testMemoryWork(t, workspace, nil, 0).none() {
		t.Fatal("an empty workspace has work")
	}
	write(harnessProgressNotePrefix+"1.json", "{}")
	testMemoryWork(t, workspace, nil, 0)
	write("poem.txt", "The ivy\n")
	write("notes/list.txt", "Salt\n")
	work := testMemoryWork(t, workspace, []string{"notes/list.txt", "poem.txt"}, 0)
	if again := testMemoryWork(t, workspace, work.Files, 0); again != work {
		t.Fatal("nothing changed and it was counted again")
	}
	workspace.handedOut("poem.txt", []byte("Another text"))
	testMemoryWork(t, workspace, []string{"notes/list.txt", "poem.txt"}, 0)
	workspace.handedOut("poem.txt", []byte("The ivy\n"))
	testMemoryWork(t, workspace, []string{"notes/list.txt"}, 0)
	write("poem.txt", "The ivy grows\n")
	testMemoryWork(t, workspace, []string{"notes/list.txt", "poem.txt"}, 0)
	workspace.Remove()
	testMemoryWork(t, workspace, nil, 0)
}

// A repository's files count while its status lists them, and its commits until its remote has them.
func TestMemoryWorkOfARepositoryIsWhatItsRemoteMisses(t *testing.T) {
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("note.txt")
	writer.server.know("sub/new.txt")
	workspace := newHarnessMemoryWorkspace(&harnessWorkspaceArgs{CapByteCount: DefaultHarnessSettings().WorkspaceBrowserByteCount})
	defer workspace.Remove()
	run := func(name string, argv ...string) {
		t.Helper()
		tree, err := newGitMemoryWorkspace(workspace, name)
		if err != nil {
			t.Fatal(err)
		}
		result := GitRun(t.Context(), &GitRunArgs{FileSystem: tree, Dir: name, Settings: DefaultGitSettings(), Args: argv,
			Committer: &GitCommitter{ClientId: evsTestId("world client"), Name: "author"},
			Connect: func(ctx context.Context, target *GitRemoteUrl) (*GitEvsArgs, error) {
				return &GitEvsArgs{Evs: writer.test.client, Taint: func(ctx context.Context) error { return ctx.Err() }}, nil
			}})
		if result.ExitCode != 0 {
			t.Fatalf("%v: %s", argv, result.Stderr)
		}
	}
	write := func(name string, text string) {
		t.Helper()
		if _, err := workspace.WriteFile(name, []byte(text)); err != nil {
			t.Fatal(err)
		}
	}
	run("clone", "clone", "ur://page.example/id:"+writer.world.repoId.String())
	testMemoryWork(t, workspace, nil, 0)
	write("clone/note.txt", "one\n")
	write("clone/sub/new.txt", "two\n")
	testMemoryWork(t, workspace, []string{"clone/note.txt", "clone/sub/new.txt"}, 0)
	run("clone", "add", "-A")
	testMemoryWork(t, workspace, []string{"clone/note.txt", "clone/sub/new.txt"}, 0)
	run("clone", "commit", "-m", "Notes")
	testMemoryWork(t, workspace, nil, 1)
	run("clone", "push")
	testMemoryWork(t, workspace, nil, 0)

	run("own", "init")
	write("own/plan.txt", "three\n")
	testMemoryWork(t, workspace, []string{"own/plan.txt"}, 0)
	run("own", "add", "-A")
	run("own", "commit", "-m", "A plan")
	testMemoryWork(t, workspace, nil, 1)
}

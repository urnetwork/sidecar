//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

// What another program does in a local agent's workspace reaches the names index by the host's events (DESIGN-COMPUTE
// §39.5, §39.6), over a watch the test drives.
package sidecar

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A workspace watched by the events the test sends, and what sends them.
func newHarnessTestWatchedWorkspace(t *testing.T) (*harnessWorkspace, func(string), func() bool) {
	t.Helper()
	workspace, err := newHarnessWorkspace(&harnessWorkspaceArgs{Parent: t.TempDir(), CapByteCount: 1024 * 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { workspace.Remove() })
	var event func(string)
	stopped := false
	workspace.followFiles(func(root string, changed func(string)) (func(), error) {
		if info, err := os.Stat(root); err != nil || !info.IsDir() {
			t.Errorf("the watch was given %q: %v", root, err)
		}
		event = changed
		return func() { stopped = true }, nil
	}, nil, nil)
	return workspace, event, func() bool { return stopped }
}

// Waits until the index has name, or has it no more.
func awaitHarnessTestName(t *testing.T, workspace *harnessWorkspace, name string, want bool) *fileCandidate {
	t.Helper()
	var row *fileCandidate
	awaitTestState(t, fmt.Sprintf("%s in the index: %t", name, want), func() bool {
		row = workspace.names.row(name)
		return (row != nil) == want
	})
	return row
}

// A file that another program writes in the workspace is indexed, the agent's own is not indexed anew, and a file keeps
// its id through a move, also where the system dropped the events.
func TestHarnessWorkspaceFindsAnotherProgramsFiles(t *testing.T) {
	workspace, event, stopped := newHarnessTestWatchedWorkspace(t)
	host := func(name string) string { return filepath.Join(workspace.HostPath(), filepath.FromSlash(name)) }
	if _, err := workspace.WriteFile("notes/own.md", []byte("the agent's")); err != nil {
		t.Fatal(err)
	}
	own := workspace.names.row("notes/own.md")

	// a program's new folder with a file, one event for each, as a watch reports them
	if err := os.MkdirAll(host("notes/export"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(host("notes/export/plan.md"), []byte("exported"), 0600); err != nil {
		t.Fatal(err)
	}
	event("notes/export")
	event("notes/export/plan.md")
	plan := awaitHarnessTestName(t, workspace, "notes/export/plan.md", true)
	if plan.file.Kind != "file" || plan.file.Size != uint64(len("exported")) {
		t.Errorf("the program's file is indexed as %+v", plan.file)
	}
	if row := workspace.names.row("notes/own.md"); row != own {
		t.Error("the agent's own file was indexed anew")
	}

	// moved, it keeps its id; events the system dropped are repaired by a scan of the whole
	if err := os.Rename(host("notes/export/plan.md"), host("plan-2.md")); err != nil {
		t.Fatal(err)
	}
	event("")
	if moved := awaitHarnessTestName(t, workspace, "plan-2.md", true); moved.file.FileId != plan.file.FileId {
		t.Error("the moved file lost its id")
	}
	if err := os.Remove(host("plan-2.md")); err != nil {
		t.Fatal(err)
	}
	event("plan-2.md")
	awaitHarnessTestName(t, workspace, "plan-2.md", false)

	if stopped() {
		t.Fatal("the watch ended before the workspace")
	}
	if err := workspace.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(workspace.HostPath()); !errors.Is(err, os.ErrNotExist) || !stopped() {
		t.Errorf("a removed workspace: %v, its watch stopped %t", err, stopped())
	}
}

// The Harness's own writes, already in the index, and what git keeps in its folder start no scan; a change does.
func TestHarnessWorkspaceWatchPassesItsOwnWritesOver(t *testing.T) {
	workspace, _, _ := newHarnessTestWatchedWorkspace(t)
	if _, err := workspace.WriteFile("a.md", []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.MkdirAll("repo/.git", 0700); err != nil {
		t.Fatal(err)
	}
	if err := workspace.rescanNames("."); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"a.md": "", "repo": "", "gone.md": "", "repo/.git": "."} {
		if dir := workspace.changedOutside([]string{name}, false); dir != want {
			t.Errorf("%s has %q scanned, want %q", name, dir, want)
		}
	}
	if err := workspace.root.WriteFile("a.md", []byte("another program's"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := workspace.root.WriteFile("repo/b.md", []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		names []string
		all   bool
		want  string
	}{
		{names: []string{"a.md"}, want: "."}, {names: []string{"repo/b.md", "gone.md"}, want: "repo"},
		{names: []string{"repo/b.md", "a.md"}, want: "."}, {all: true, want: "."},
	} {
		if dir := workspace.changedOutside(step.names, step.all); dir != step.want {
			t.Errorf("%v, all %t, has %q scanned, want %q", step.names, step.all, dir, step.want)
		}
	}

	// git's own files are nobody's event, and more names than are kept stand for everything
	events := &harnessWorkspaceEvents{limit: 2, pending: make(chan struct{}, 1)}
	events.changed("repo/.git/index")
	if len(events.pending) != 0 {
		t.Error("git's own file asks for a scan")
	}
	events.changed("one")
	events.changed("one")
	events.changed("two")
	if names, all := events.take(); len(names) != 2 || all || len(events.pending) != 0 {
		t.Errorf("two names were taken as %v, all %t", names, all)
	}
	for _, name := range []string{"one", "two", "three"} {
		events.changed(name)
	}
	if names, all := events.take(); len(names) != 0 || !all {
		t.Errorf("three names past the bound were taken as %v, all %t", names, all)
	}
}

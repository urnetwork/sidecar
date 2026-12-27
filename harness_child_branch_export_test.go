//go:build !ios_extension && !sidecar_http && !js && !windows

package sidecar

// A writer's copy of its lead's clone, for the tests outside the package.

import "testing"

// The copy a writer starts from, its lead's clone made by lead in a workspace of its own, and the writer's branch.
func HarnessWriterCopyForTest(t *testing.T, lead func(files GitFileSystem)) (GitFileSystem, string) {
	t.Helper()
	parent, child := newGitTestToolWorld(t, nil), newGitTestToolWorld(t, nil)
	lead(parent.fileSystem("repo"))
	writer := &harnessAgent{workspace: child.workspace, run: child.run}
	if err := writer.copyParentBranches(t.Context(), &harnessAgent{
		workspace: parent.workspace, run: parent.run, workspaceRef: &harnessWorkspaceRef{workspace: parent.workspace, owners: 1},
	}); err != nil {
		t.Fatal(err)
	}
	if len(writer.branches) != 1 {
		t.Fatalf("the writer's branches are %v", writer.branches)
	}
	return child.fileSystem("repo"), writer.branches[0].name
}

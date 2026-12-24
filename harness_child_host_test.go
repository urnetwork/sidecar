//go:build !ios_extension && !sidecar_http && !js && !windows && !ios && !android && !sdk_mobile_bind

package sidecar

import (
	"path/filepath"
	"strings"
	"testing"
)

// A child's commits in an outside repository come back to its parent on this device: the parent merges them, and the
// host heard of none of it.
func TestHarnessWriterReturnsOutsideBranch(t *testing.T) {
	ctx := t.Context()
	world, person, _ := newTestGitHostTool(t)
	if text, details := world.git("clone", "git@code.example:acme/app.git"); details.ExitCode != 0 {
		t.Fatal(text)
	}
	person.world.server.forget()
	child := newGitTestToolWorld(t, nil)
	child.tool.hosts, child.tool.personOf = person, testGitPerson
	harness := &Harness{gitStoreOf: func(remote string) string {
		if remote != "git@code.example:acme/app.git" {
			t.Errorf("a store asked for %q", remote)
		}
		return filepath.Join(person.root, gitHostStoreName("code.example/acme/app")+".git")
	}}
	world.run.harness, child.run.harness = harness, harness
	parent := &harnessAgent{harness: harness, workspace: world.workspace, run: world.run, workspaceRef: &harnessWorkspaceRef{workspace: world.workspace, owners: 1}}
	writer := &harnessAgent{harness: harness, parent: parent, workspace: child.workspace, run: child.run}
	if err := writer.copyParentBranches(ctx, parent); err != nil {
		t.Fatal(err)
	}
	if len(writer.branches) != 1 || !writer.run.Tainted() {
		t.Fatalf("child branches %v, tainted %v", writer.branches, writer.run.Tainted())
	}
	child.write("app/README.md", "the child's\n")
	if text, details := child.git("-C", "app", "commit", "-am", "The child's work"); details.ExitCode != 0 {
		t.Fatal(text)
	}
	branch := writer.branches[0]
	for range 2 {
		if err := writer.returnBranch(ctx, branch); err != nil {
			t.Fatal(err)
		}
	}
	if len(parent.publishedChildren("app")) != 1 {
		t.Error("the parent doesn't know the branch")
	}
	if text, details := world.git("-C", "app", "merge", branch.name); details.ExitCode != 0 {
		t.Fatal(text)
	}
	if content, _, err := world.workspace.ReadFile("app/README.md", 100); err != nil || string(content) != "the child's\n" {
		t.Errorf("%q, %v", content, err)
	}
	if log := gitStock(t, filepath.Join(world.workspace.HostPath(), "app"), "log", "-1", "--format=%an %s"); strings.TrimSpace(log) != "Ada The child's work" {
		t.Errorf("%q", log)
	}
	if noted := person.world.server.noted(); len(noted) != 0 || len(person.cards) != 0 {
		t.Errorf("%q, %q", noted, person.cards)
	}
}

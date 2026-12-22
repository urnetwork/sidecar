//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
)

// A pushed branch is one open thread, brought to each new tip; opening its pull request turns that thread into the pull
// request's; a branch the person dropped stays dropped until it moves (§36.16; IMP-9, IMP-14).
func TestProgramImportThreads(t *testing.T) {
	ctx := t.Context()
	store, _ := newThreadTestStore(nil)
	branch := testImportBranch(t)
	ref := branch.Version.Program.Import
	run := ProgramImportExecution{RunId: branch.Run, AgentId: NewId()}
	file := func(name string, tip EvsGitOid) *ThreadVersion {
		t.Helper()
		pushed := *branch
		pushed.Branch = name
		version, err := fileImportBranch(ctx, store, importBranchThread(ref, run, &pushed, tip, store.Settings()))
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	counted := func() map[string]*Thread {
		t.Helper()
		versions, err := store.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		open := map[string]*Thread{}
		for _, version := range versions {
			if thread := version.Thread; thread.State.Counted() {
				if open[thread.Where.Branch] != nil {
					t.Fatalf("two threads for %s", thread.Where.Branch)
				}
				open[thread.Where.Branch] = thread
			}
		}
		return open
	}
	other := "ur/" + ref.Name + "/other"
	first := file(branch.Branch, branch.Tip)
	file(other, branch.Base)
	moved := EvsGitOid{9}
	if again := file(branch.Branch, moved); again.Thread.Id != first.Thread.Id {
		t.Fatal("a second push opened a second thread")
	}
	thread := counted()[branch.Branch]
	if thread == nil || thread.What != ThreadWhatChildBranch || *thread.Where.Oid != moved || thread.Where.Repository != "ur://acme/api" ||
		thread.Where.Count != 2 || thread.WaitsOn != ThreadWaitsOnPerson || *thread.Source.RunId != run.RunId {
		t.Fatalf("the branch's thread %+v", thread)
	}

	pull := func(name string, tip EvsGitOid, id string) {
		t.Helper()
		pushed := *branch
		pushed.Branch = name
		if err := fileImportPull(ctx, store, importBranchThread(ref, run, &pushed, tip, store.Settings()), id); err != nil {
			t.Fatal(err)
		}
	}
	pull(branch.Branch, moved, "7")
	pull(branch.Branch, moved, "7")
	file(branch.Branch, EvsGitOid{10})
	open := counted()
	if thread = open[branch.Branch]; len(open) != 2 || thread.Id != first.Thread.Id || thread.What != ThreadWhatPullRequest ||
		thread.Where.PullRequest != "7" || *thread.Where.Oid != (EvsGitOid{10}) || open[other].What != ThreadWhatChildBranch {
		t.Fatalf("the pull request's thread %+v among %d", thread, len(open))
	}

	drop := &ThreadClose{By: ThreadCloserPerson, Evidence: ThreadEvidenceDropped, AtMillis: 1}
	if _, err := store.Close(ctx, open[other].Id, ThreadStateDropped, drop, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	if file(other, branch.Base); counted()[other] != nil {
		t.Fatal("a dropped branch came back unmoved")
	}
	pull(other, branch.Base, "8")
	if thread = counted()[other]; thread == nil || thread.Where.PullRequest != "8" {
		t.Fatalf("a dropped branch's pull request: %+v", thread)
	}
}

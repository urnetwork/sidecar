//go:build !ios_extension && !sidecar_http && !js

package sidecar

// The threads of an import's branches and pull requests (program_import_threads.go).

import (
	"context"
	"maps"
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

	// the import's page has each once, the newest first, and no other import's
	file("ur/"+ref.Name+"-two/limits", branch.Tip)
	if _, err := store.Close(ctx, first.Thread.Id, ThreadStateFinished, &ThreadClose{By: ThreadCloserPerson, Evidence: ThreadEvidenceMergedPullRequest, AtMillis: 2}, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	third := "ur/" + ref.Name + "/third"
	file(third, branch.Tip)
	drop.AtMillis = 3
	if _, err := store.Close(ctx, file("ur/"+ref.Name+"/dropped", branch.Tip).Thread.Id, ThreadStateDropped, drop, RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	rows, err := listImportBranches(ctx, store, ref.Name)
	if err != nil {
		t.Fatal(err)
	}
	byBranch := map[string]ProgramImportBranchRow{}
	for _, row := range rows {
		byBranch[row.Branch] = row
	}
	fetch := func(name string) string { return "git fetch ur://acme/api refs/heads/" + name }
	if want := map[string]ProgramImportBranchRow{
		branch.Branch: {Repository: "ur://acme/api", Branch: branch.Branch, PullRequest: "7", State: "finished"},
		other:         {Repository: "ur://acme/api", Branch: other, PullRequest: "8", State: "open", Fetch: fetch(other)},
		third:         {Repository: "ur://acme/api", Branch: third, State: "open", Fetch: fetch(third)},
	}; len(rows) != len(want) || !maps.Equal(byBranch, want) {
		t.Fatalf("the import's page lists %+v", rows)
	}
}

// The branches are on the page of one import, a removed one's among them, and an unreachable vault hides nothing else.
func TestProgramImportPageBranches(t *testing.T) {
	p, _ := testProgramImportDefinition(t)
	p.Import.Removed, p.Import.Enclave, p.Import.Snapshot = true, "", ""
	host := &importBranchFixture{importRemovedFixture: &importRemovedFixture{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)},
		versions: []*ProgramVersion{{Program: p, EntryId: NewId(), Source: RecordSourceApprover}}}, asked: p.Import.Name}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	for _, unread := range []error{nil, ErrThreadVaultUnavailable} {
		host.err = unread
		rows, err := settings.ShownPacks(t.Context(), p.Import.Name)
		if err != nil || len(rows) != 1 || rows[0].Phase != "removed" || len(rows[0].Branches) != 1 || rows[0].Branches[0].Branch != "ur/x/y" || rows[0].BranchesUnread != (unread != nil) {
			t.Errorf("with %v: %+v, %v", unread, rows, err)
		}
	}
	host.asked = "no other name"
	if _, err := settings.ShownPacks(t.Context(), ""); err != nil {
		t.Errorf("the list of imports: %v", err)
	}
}

// A removed import whose one branch stays.
type importBranchFixture struct {
	*importRemovedFixture
	asked string
	err   error
}

// The one branch, for the import asked for.
func (self *importBranchFixture) importBranches(_ context.Context, name string) ([]ProgramImportBranchRow, error) {
	if name != self.asked {
		return nil, ErrProgramImportChanged
	}
	return []ProgramImportBranchRow{{Repository: "ur://acme/api", Branch: "ur/x/y", State: "open"}}, self.err
}

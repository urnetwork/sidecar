//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A device whose agents work in folders of its own, its threads in memory and its approvals given.
type AgentFoldersForTest struct {
	device    *Harness
	store     *ThreadStore
	Approvals int
}

// The device that keeps its agents' folders in parent and reaches a clone's origin by args, as client.
func NewAgentFoldersForTest(parent string, args *GitEvsArgs, client Id) *AgentFoldersForTest {
	self := &AgentFoldersForTest{}
	store, log := newThreadTestStore(nil)
	self.store = store
	self.device = &Harness{clock: RealClock{}, settings: DefaultHarnessSettings(), workspaceParent: parent}
	threads := &harnessThreads{harness: self.device, store: &testThreadEnclaveStore{ThreadStore: store, device: log.writer}}
	self.device.threads = threads
	threads.work.approve = threadTestGate(&self.Approvals)
	threads.work.folder = func(v *ThreadVersion) (*threadAgentFolder, ThreadFinishRunner) {
		folder := threads.agentFolder(v.Thread)
		if folder == nil {
			return nil, nil
		}
		return folder, newThreadFolderFinish(folder, func(context.Context, *GitRemoteUrl) (*GitEvsArgs, Id, error) { return args, client, nil })
	}
	return self
}

// The folder of a new agent.
func (self *AgentFoldersForTest) Folder(t *testing.T) string {
	t.Helper()
	folder, lock, err := makeHarnessFolder(self.device.workspacesFolder(), harnessWorkspaceOwner{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.release() })
	return folder
}

// Files what a run of an agent of this device left on branch in repository, as its end check does.
func (self *AgentFoldersForTest) File(t *testing.T, repository string, what ThreadWhat, branch string) *ThreadVersion {
	t.Helper()
	scan, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: repository})
	if err != nil || scan.Unverified != nil {
		t.Fatalf("the scan %+v, %v", scan, err)
	}
	for _, finding := range scan.Findings {
		if finding.What == what && finding.Where.Branch == branch {
			run, agent := NewId(), NewId()
			finding.Source = ThreadSource{Kind: ThreadSourceRun, RunId: &run, AgentId: &agent, Harness: "ur"}
			filed, err := self.store.File(t.Context(), &ThreadFileArgs{Thread: finding, Source: RecordSourceObserved})
			if err != nil {
				t.Fatal(err)
			}
			return filed.Version
		}
	}
	t.Fatalf("the scan found no such work on %s: %+v", branch, scan.Findings)
	return nil
}

// The sheet of version's Finish by a merge.
func (self *AgentFoldersForTest) Preview(t *testing.T, version *ThreadVersion) *ThreadPreview {
	t.Helper()
	sheet, err := self.device.PreviewThread(t.Context(), self.choice(version))
	if err != nil {
		t.Fatal(err)
	}
	return sheet
}

// Confirms that sheet.
func (self *AgentFoldersForTest) Apply(t *testing.T, version *ThreadVersion, sheet *ThreadPreview) error {
	t.Helper()
	return self.device.ApplyThread(t.Context(), self.choice(version), sheet.Digest, SidecarActConfirmed)
}

// See Preview.
func (self *AgentFoldersForTest) choice(version *ThreadVersion) *ThreadChoice {
	return &ThreadChoice{Id: threadReviewId(version.Thread.Id), Verb: ThreadFinish, Practice: ThreadFinishMerge}
}

// The thread as it stands now.
func (self *AgentFoldersForTest) Now(t *testing.T, version *ThreadVersion) *Thread {
	t.Helper()
	held, err := self.store.Get(t.Context(), version.Thread.Id)
	if err != nil {
		t.Fatal(err)
	}
	return held.Thread
}

// The work is found by its folder's name in the place this device keeps such folders in now, and in no other folder.
func TestThreadAgentFolderIsFoundByItsName(t *testing.T) {
	folders := NewAgentFoldersForTest(t.TempDir(), nil, Id{})
	folder := folders.Folder(t)
	run := NewId()
	of := func(repository string) *threadAgentFolder {
		return folders.device.threads.agentFolder(&Thread{Kind: ThreadKindWork, What: ThreadWhatUnmerged,
			Source: ThreadSource{Kind: ThreadSourceRun, RunId: &run}, Where: ThreadWhere{Repository: repository}})
	}
	if found := of(filepath.Join(folder, "a", "book")); found == nil || found.place != "a/book" || found.host != folder {
		t.Errorf("the agent's folder: %+v", found)
	}
	// iOS gives an app another place at an update
	if found := of(filepath.Join(string(filepath.Separator), "moved", filepath.Base(folder), "book")); found == nil || found.place != "book" || found.host != folder {
		t.Errorf("the agent's folder at its earlier place: %+v", found)
	}
	other := folders.Folder(t)
	if found := of(filepath.Join(folder, filepath.Base(other), "book")); found == nil || found.host != folder {
		t.Errorf("a folder that an agent named as another agent's: %+v", found)
	}
	for _, name := range []string{filepath.Join(t.TempDir(), "book"), filepath.Join(folder+"0", "book"), filepath.Join(t.TempDir(), "ur-harness-0123456789abcdef", "book")} {
		if found := of(name); found != nil {
			t.Errorf("%s is no agent's: %+v", name, found)
		}
	}
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if found := of(filepath.Join(folder, "book")); found != nil {
		t.Errorf("a folder that is gone: %+v", found)
	}
}

// Drop archives a branch of an agent's own folder, which nobody added, and Restore puts it back.
func TestThreadAgentFolderDropsAndRestoresABranch(t *testing.T) {
	added, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h, store, evs := threadDropFixture(t, added)
	h.settings, h.workspaceParent = DefaultHarnessSettings(), t.TempDir()
	drops := h.threads.work.drops
	drops.files = &threadDropFolders{agent: h.threads.agentFolder, threadDropFiles: drops.files}
	folder, lock, err := makeHarnessFolder(h.workspaceParent, harnessWorkspaceOwner{})
	if err != nil {
		t.Fatal(err)
	}
	defer lock.release()
	repo := filepath.Join(folder, "book")
	threadTestGit(t, folder, "init", "-q", "-b", "main", repo)
	threadTestWrite(t, repo, "cake.txt", "Flour\n")
	threadTestGit(t, repo, "add", ".")
	threadTestGit(t, repo, "commit", "-q", "-m", "Cake")
	threadTestGit(t, repo, "switch", "-q", "-c", "pears")
	threadTestWrite(t, repo, "pears.txt", "Pears\n")
	threadTestGit(t, repo, "add", ".")
	threadTestGit(t, repo, "commit", "-q", "-m", "Pears")
	tip := threadTestGit(t, repo, "rev-parse", "pears")
	threadTestGit(t, repo, "switch", "-q", "main")

	scan, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: repo})
	if err != nil {
		t.Fatal(err)
	}
	found := (*Thread)(nil)
	for _, finding := range scan.Findings {
		if finding.Where.Branch == "pears" {
			found = finding
		}
	}
	if found == nil {
		t.Fatalf("the scan found no branch: %+v", scan.Findings)
	}
	run := NewId()
	found.Source = ThreadSource{Kind: ThreadSourceRun, RunId: &run, Harness: "ur"}
	version := threadActionFixture(t, store, found)
	branches := func() string {
		return threadTestGit(t, repo, "branch", "--format=%(refname:short) %(objectname)", "--list", "pears")
	}
	for _, act := range []struct {
		verb string
		want string
	}{{verb: ThreadDrop}, {verb: ThreadRestore, want: "pears " + tip}} {
		choice := &ThreadChoice{Id: threadReviewId(version.Thread.Id), Verb: act.verb}
		sheet, err := h.PreviewThread(t.Context(), choice)
		if err != nil {
			t.Fatalf("%v: %v", act.verb, err)
		}
		if err := h.ApplyThread(t.Context(), choice, sheet.Digest, SidecarActConfirmed); err != nil {
			t.Fatalf("%v: %v", act.verb, err)
		}
		if held := branches(); held != act.want && held != act.want+"\n" {
			t.Errorf("after %v the branch is %q", act.verb, held)
		}
	}
	if len(evs.body) == 0 {
		t.Error("nothing was archived")
	}
}

//go:build !ios_extension && !sidecar_http && !js && !plan9 && !wasip1 && !ios && !android && !sdk_mobile_bind

// Exercises the situation note's Git facts with real native workspaces, repository objects and status readers.

package sidecar

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// Initializes a bundled Git fixture at a chosen location within this agent's workspace.
func harnessSituationGitTestRepository(t *testing.T, agent *harnessAgent, name string, branch string) (*GitRepository, string) {
	t.Helper()
	dir := filepath.Join(agent.workspace.HostPath(), name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	files, closeFiles, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFiles() })
	repository, err := InitGitRepository(t.Context(), &GitInitArgs{FileSystem: files, Branch: branch})
	if err != nil {
		t.Fatal(err)
	}
	return repository, dir
}

// Writes a file under a fixture worktree.
func harnessSituationGitTestWrite(t *testing.T, dir string, name string, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Reads the bounded native counts and the three first-parent commit ids, without rewriting the config.
func TestHarnessSituationWorktreeReadsNativeFacts(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	repository, dir := harnessSituationGitTestRepository(t, agent, "checkout", "topic/Current")
	other := world.agent(t, nil).(*harnessAgent)
	harnessSituationGitTestRepository(t, other, ".", "private-other-run")
	tree := gitTestTree(t, repository.Objects(), []gitTestFile{
		{path: "tracked.txt", mode: EvsGitModeFile, content: "tracked before"},
		{path: "staged.txt", mode: EvsGitModeFile, content: "staged before"},
	})
	first := gitTestCommit(t, repository.Objects(), tree, nil, "first private subject")
	second := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{first}, "second private subject")
	third := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{second}, "third private subject")
	otherParent := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{first}, "other parent")
	fourth := gitTestCommit(t, repository.Objects(), tree, []EvsGitOid{third, otherParent}, "fourth private subject")
	if err := repository.Refs().Set(GitBranchPrefix+"topic/Current", fourth); err != nil {
		t.Fatal(err)
	}
	gitTestCheckout(t, repository, &GitCheckoutArgs{Tree: tree})
	harnessSituationGitTestWrite(t, dir, "staged.txt", "changed and staged")
	if err := repository.Add(t.Context(), &GitAddArgs{Paths: []string{"staged.txt"}}); err != nil {
		t.Fatal(err)
	}
	harnessSituationGitTestWrite(t, dir, "tracked.txt", "changed and unstaged")
	harnessSituationGitTestWrite(t, dir, "untracked-private-path", "private file")
	config := []byte("[core]\n\trepositoryformatversion = 0\n# fixture formatting to keep\n")
	harnessSituationGitTestWrite(t, dir, gitConfigName, string(config))
	if err := os.Remove(filepath.Join(dir, filepath.FromSlash(gitUrTempDirectory))); err != nil {
		t.Fatal(err)
	}

	snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id())
	if snapshot == nil || snapshot.branch != "topic/Current" || snapshot.detached ||
		!slices.Equal(snapshot.commitIds, []EvsGitOid{fourth, third, second}) {
		t.Fatalf("worktree snapshot = %+v", snapshot)
	}
	want := harnessSituationGitStatus{stagedPathCount: 1, unstagedPathCount: 1, untrackedEntryCount: 1}
	if snapshot.status == nil || *snapshot.status != want {
		t.Fatalf("worktree status = %+v, want %+v", snapshot.status, want)
	}
	if got := world.harness.situationWorktree(t.Context(), agent.Id(), other.Run().Id()); got != nil {
		t.Fatalf("a different run selected a worktree: %+v", got)
	}
	if content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(gitConfigName))); err != nil || !bytes.Equal(content, config) {
		t.Fatalf("read changed the config: %q, %v", content, err)
	}
	for _, name := range []string{gitUrTempDirectory, gitIndexLockName} {
		if _, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(name))); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("read materialized %q: %v", name, err)
		}
	}
}

// No worktree, the wrong run, ambiguous children and an untrusted native worktree yield no facts.
func TestHarnessSituationWorktreeOmitsUnavailableFacts(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	read := func() *harnessSituationWorktree {
		return world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id())
	}
	if snapshot := read(); snapshot != nil {
		t.Fatalf("empty workspace reported facts: %+v", snapshot)
	}
	harnessSituationGitTestRepository(t, agent, "first", "first")
	harnessSituationGitTestRepository(t, agent, "second", "second")
	if snapshot := read(); snapshot != nil {
		t.Fatalf("ambiguous workspace reported facts: %+v", snapshot)
	}
	repository, _ := harnessSituationGitTestRepository(t, agent, ".", "untrusted")
	if err := gitMarkUntrusted(repository.fileSystem); err != nil {
		t.Fatal(err)
	}
	if snapshot := read(); snapshot != nil {
		t.Fatalf("untrusted worktree reported facts: %+v", snapshot)
	}
}

// A corrupt ancestor does not become a reported id and unsupported branch text is withheld.
func TestHarnessSituationWorktreeChecksBranchAndCommitBytes(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	if harnessSituationSafeBranch(strings.Repeat("a", harnessSituationNoteMaxBytes+1)) {
		t.Fatal("branch past the note byte limit was accepted")
	}
	branch := "branch\u202ewith-unsafe-text"
	repository, dir := harnessSituationGitTestRepository(t, agent, ".", branch)
	parentId := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, nil, "parent")
	headId := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, []EvsGitOid{parentId}, "head")
	if err := repository.Refs().Set(GitBranchPrefix+branch, headId); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(gitObjectName(headId))))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(gitObjectName(parentId))), content, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id())
	if snapshot == nil || snapshot.branch != "" || snapshot.detached || !slices.Equal(snapshot.commitIds, []EvsGitOid{headId}) {
		t.Fatalf("unsafe branch or unverified ancestor in snapshot: %+v", snapshot)
	}
	if err := repository.Refs().SetHead(&GitHead{Oid: &headId}); err != nil {
		t.Fatal(err)
	}
	snapshot = world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id())
	if snapshot == nil || snapshot.branch != "" || !snapshot.detached || !slices.Equal(snapshot.commitIds, []EvsGitOid{headId}) {
		t.Fatalf("detached facts do not match their held commit: %+v", snapshot)
	}
}

// Paths that replace fixed Git directories with links cannot redirect the facts to another root.
func TestHarnessSituationWorktreeRejectsLinkedGitBoundaries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, name := range []string{".git", ".git/refs", ".git/objects", ".git/ur"} {
		agent := world.agent(t, nil).(*harnessAgent)
		_, dir := harnessSituationGitTestRepository(t, agent, ".", "held")
		original := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.Rename(original, original+"-redirect"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Base(original)+"-redirect", original); err != nil {
			t.Fatal(err)
		}
		if snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id()); snapshot != nil {
			t.Fatalf("%s link supplied facts: %+v", name, snapshot)
		}
	}

	agent := world.agent(t, nil).(*harnessAgent)
	other := world.agent(t, nil).(*harnessAgent)
	_, dir := harnessSituationGitTestRepository(t, other, ".", "other")
	if err := os.Symlink(dir, filepath.Join(agent.workspace.HostPath(), "other")); err != nil {
		t.Fatal(err)
	}
	if snapshot := world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id()); snapshot != nil {
		t.Fatalf("linked workspace exposed another run's worktree: %+v", snapshot)
	}
}

// A link below a refs or objects directory cannot reach a valid ref or object elsewhere in the same worktree.
func TestHarnessSituationWorktreeHonorsAnchoredRefAndObjectRoots(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, metadataPart := range []string{"refs", "objects"} {
		agent := world.agent(t, nil).(*harnessAgent)
		repository, dir := harnessSituationGitTestRepository(t, agent, ".", "held")
		headId := gitTestCommit(t, repository.Objects(), EvsGitEmptyTreeOid, nil, "held commit")
		if err := repository.Refs().Set(GitBranchPrefix+"held", headId); err != nil {
			t.Fatal(err)
		}
		read := func() *harnessSituationWorktree {
			return world.harness.situationWorktree(t.Context(), agent.Id(), agent.Run().Id())
		}
		if snapshot := read(); snapshot == nil || !slices.Equal(snapshot.commitIds, []EvsGitOid{headId}) {
			t.Fatalf("fixture did not expose the held commit: %+v", snapshot)
		}
		name := filepath.Join(dir, ".git", "refs", "heads")
		if metadataPart == "objects" {
			name = filepath.Dir(filepath.Join(dir, filepath.FromSlash(gitObjectName(headId))))
		}
		redirect := metadataPart + "-redirect"
		if err := os.Rename(name, filepath.Join(dir, ".git", redirect)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", redirect), name); err != nil {
			t.Fatal(err)
		}
		if snapshot := read(); snapshot != nil && (len(snapshot.commitIds) != 0 || snapshot.status != nil) {
			t.Fatalf("%s escape supplied history or status: %+v", metadataPart, snapshot)
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file system that clones by copying, as a host that shares blocks answers, and counts its clones.
type gitTestCloningFileSystem struct {
	GitFileSystem
	names []string
}

func (self *gitTestCloningFileSystem) cloneFile(source *os.File, name string, perm fs.FileMode, byteCount int64) (bool, error) {
	out, err := self.GitFileSystem.Create(name, perm, true)
	if err != nil {
		return false, err
	}
	defer out.Close()
	self.names = append(self.names, filepath.Base(source.Name()))
	_, err = io.Copy(out, source)
	return true, err
}

// A checkout clones what another worktree of the repo holds unchanged, and writes from the blob what that worktree
// changed since, though its size and its index say otherwise; on a file system that clones nothing it writes all.
func TestCheckoutClonesOnlyWhatIsTheBlob(t *testing.T) {
	ctx := t.Context()
	settings := DefaultGitSettings()
	directory := filepath.Join(t.TempDir(), "store.git")
	fileContents := map[string]string{
		"same.txt": strings.Repeat("same\n", 2000), "changed.txt": strings.Repeat("blob\n", 2000), "small.txt": "small\n",
		"bin/run": strings.Repeat("run\n", 2000),
	}
	newWorktree := func(fileSystem GitFileSystem, dir string) *GitRepository {
		t.Helper()
		repository, err := InitGitRepository(ctx, &GitInitArgs{FileSystem: fileSystem, Settings: settings, Branch: "main"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { repository.Close() })
		if err := repository.borrowFrom(directory, dir, true, nil); err != nil {
			t.Fatal(err)
		}
		_, release, err := repository.holdStore(ctx)
		if err != nil {
			t.Fatal(err)
		}
		release()
		tree := &EvsGitTree{}
		bin, err := repository.objects.WriteGitObject(evsGitBlobKind, []byte(fileContents["bin/run"]))
		if err != nil {
			t.Fatal(err)
		}
		binOid, err := repository.objects.WriteTree(&EvsGitTree{Entries: []EvsGitTreeEntry{{Mode: EvsGitModeExecutable, Name: []byte("run"), Oid: bin}}})
		if err != nil {
			t.Fatal(err)
		}
		tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeDirectory, Name: []byte("bin"), Oid: binOid})
		for _, name := range []string{"same.txt", "changed.txt", "small.txt"} {
			oid, err := repository.objects.WriteGitObject(evsGitBlobKind, []byte(fileContents[name]))
			if err != nil {
				t.Fatal(err)
			}
			tree.Entries = append(tree.Entries, EvsGitTreeEntry{Mode: EvsGitModeFile, Name: []byte(name), Oid: oid})
		}
		treeOid, err := repository.objects.WriteTree(tree)
		if err != nil {
			t.Fatal(err)
		}
		who, err := (&EvsGitIdent{Name: []byte("a"), Email: []byte("a@example.com"), TimeSeconds: 1700000000, TimeZone: "+0000"}).Encode()
		if err != nil {
			t.Fatal(err)
		}
		commit, err := repository.objects.WriteCommit(&EvsGitCommit{TreeOid: treeOid, Author: who, Committer: who, Message: []byte("files\n")})
		if err != nil {
			t.Fatal(err)
		}
		if err := repository.refs.Set(GitBranchPrefix+"main", commit); err != nil {
			t.Fatal(err)
		}
		if _, err := repository.Reset(ctx, GitResetHard, "HEAD"); err != nil {
			t.Fatal(err)
		}
		return repository
	}
	open := func() (string, GitFileSystem) {
		t.Helper()
		dir := t.TempDir()
		fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { closeFileSystem() })
		return dir, fileSystem
	}
	holds := func(dir string) {
		t.Helper()
		for name, content := range fileContents {
			held, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || string(held) != content {
				t.Fatalf("%s holds %d bytes that are not its blob's: %v", name, len(held), err)
			}
		}
		if info, err := os.Stat(filepath.Join(dir, "bin/run")); err != nil || info.Mode().Perm()&0o100 == 0 {
			t.Fatalf("bin/run is no executable: %v", err)
		}
	}
	first, firstFiles := open()
	newWorktree(firstFiles, first)
	holds(first)
	changed := strings.Repeat("LIES\n", 2000)
	if err := os.WriteFile(filepath.Join(first, "changed.txt"), []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	second, secondFiles := open()
	cloning := &gitTestCloningFileSystem{GitFileSystem: secondFiles}
	newWorktree(cloning, second)
	holds(second)
	if asked := strings.Join(cloning.names, " "); !strings.Contains(asked, "same.txt") || !strings.Contains(asked, "run") || strings.Contains(asked, "small.txt") {
		t.Fatalf("the checkout cloned %q", asked)
	}
	if held, err := os.ReadFile(filepath.Join(first, "changed.txt")); err != nil || string(held) != changed {
		t.Fatalf("the first worktree's own file was changed: %v", err)
	}
	// this host's file system, whatever it answers
	third, thirdFiles := open()
	newWorktree(thirdFiles, third)
	holds(third)
}

// A worktree of an agent's workspace clones too: the clone counts against the workspace's cap as a write does, one past
// it leaves nothing, and its name is published.
func TestWorkspaceClonesWithinItsCap(t *testing.T) {
	workspace := newHarnessTestWorkspace(t, 4096)
	from := filepath.Join(t.TempDir(), "source.txt")
	if err := os.WriteFile(from, []byte(strings.Repeat("ten bytes\n", 300)), 0o600); err != nil {
		t.Fatal(err)
	}
	fileSystem, closeFileSystem, err := newGitWorkspaceFileSystem(workspace, "repo")
	if err != nil {
		t.Fatal(err)
	}
	cloner, ok := fileSystem.(gitFileCloner)
	if !ok {
		t.Fatal("a workspace's worktree clones nothing")
	}
	clone := func(name string) (bool, error) {
		t.Helper()
		source, err := os.Open(from)
		if err != nil {
			t.Fatal(err)
		}
		defer source.Close()
		return cloner.cloneFile(source, name, 0o644, 3000)
	}
	holds := func(want int64) {
		t.Helper()
		if used, err := workspace.Usage(); err != nil || used != want {
			t.Fatalf("the workspace holds %d bytes, not %d: %v", used, want, err)
		}
	}
	tree := fileSystem.(*gitWorkspaceFileSystem)
	host := tree.GitFileSystem
	tree.GitFileSystem = &gitTestCloningFileSystem{GitFileSystem: host}
	if cloned, err := clone("first.txt"); err != nil || !cloned {
		t.Fatalf("cloned %v: %v", cloned, err)
	}
	holds(3000)
	// this host's file system, which takes the bytes before it asks for the clone
	tree.GitFileSystem = host
	if cloned, err := clone("second.txt"); cloned || !errors.Is(err, ErrGitWorkspaceFull) {
		t.Fatalf("a clone past the cap: %v, %v", cloned, err)
	}
	if _, err := fileSystem.Lstat("second.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a refused clone left a file: %v", err)
	}
	holds(3000)
	if err := closeFileSystem(); err != nil {
		t.Fatal(err)
	}
	names := workspace.names.snapshot().paths
	if row := names["repo/first.txt"]; row == nil || row.file.Size != 3000 || names["repo/second.txt"] != nil {
		t.Fatalf("the names hold %+v for the clone", row)
	}
}

// GIT-M13-05's oracle (DESIGN-COMPUTE §13.4: go-git stays the tests' oracle and never enters the root module): every
// commit and tree the bundled git's porcelain writes decodes in go-git to the same fields and encodes back, in go-git,
// to the same bytes, so its oid is go-git's too, over a history of an amend, an executable, a link and nested trees.

package mlsinterop

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A fixed clock for the porcelain's dates.
func gitOracleSettings() *sidecar.GitSettings {
	settings := sidecar.DefaultGitSettings()
	settings.Clock = sidecartest.NewFakeClock(time.Unix(1767225600, 0))
	return settings
}

// go-git's encoding of an object it decoded, held equal to the bytes it came from.
func gitOracleRoundTrip(t *testing.T, kind plumbing.ObjectType, content []byte, decoded interface {
	Decode(plumbing.EncodedObject) error
	Encode(plumbing.EncodedObject) error
}) {
	t.Helper()
	in := &plumbing.MemoryObject{}
	in.SetType(kind)
	in.Write(content)
	if err := decoded.Decode(in); err != nil {
		t.Fatalf("go-git refuses the bundled git's %s: %v", kind, err)
	}
	out := &plumbing.MemoryObject{}
	if err := decoded.Encode(out); err != nil {
		t.Fatal(err)
	}
	reader, err := out.Reader()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded, content) {
		t.Fatalf("go-git encodes the bundled git's %s otherwise:\n%q\n%q", kind, content, encoded)
	}
	if in.Hash() != out.Hash() {
		t.Fatalf("go-git hashes the %s to %s and %s", kind, in.Hash(), out.Hash())
	}
}

func TestCommitObjectsEqualGoGit(t *testing.T) {
	dir := t.TempDir()
	fileSystem, closeFileSystem, err := sidecar.NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	committer := &sidecar.GitCommitter{ClientId: sidecar.NewId(), Name: "agent one"}
	run := func(args ...string) {
		t.Helper()
		result := sidecar.GitRun(context.Background(), &sidecar.GitRunArgs{FileSystem: fileSystem, Dir: dir, Settings: gitOracleSettings(), Args: args, Committer: committer})
		if result.ExitCode != 0 {
			t.Fatalf("git %v: %d %s", args, result.ExitCode, result.Stderr)
		}
	}
	write := func(path string, content string, mode os.FileMode) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	run("init")
	write("README.md", "# readme\n", 0o644)
	write("src/main.go", "package main\n", 0o644)
	write("bin/run.sh", "#!/bin/sh\n", 0o755)
	if err := os.Symlink("README.md", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	run("add", "-A")
	run("commit", "-m", "first", "-m", "a body\nof two lines")
	write("src/main.go", "package main\n\nfunc main() {}\n", 0o644)
	run("commit", "-a", "-m", "second")
	run("commit", "--allow-empty", "-m", "third, empty")
	run("commit", "--amend", "-m", "third, amended")

	repository, err := sidecar.OpenGitRepository(context.Background(), &sidecar.GitOpenArgs{FileSystem: fileSystem})
	if err != nil {
		t.Fatal(err)
	}
	objects := repository.Objects()
	tip, err := repository.Refs().ResolveHead()
	if err != nil || tip == nil {
		t.Fatalf("HEAD: %v", err)
	}
	// every commit and tree of the history, each through go-git's codec and back
	seen := map[sidecar.EvsGitOid]bool{}
	var walkTree func(oid sidecar.EvsGitOid)
	walkTree = func(oid sidecar.EvsGitOid) {
		if seen[oid] {
			return
		}
		seen[oid] = true
		kind, content, err := objects.ReadGitObject(context.Background(), oid)
		if err != nil || kind != "tree" {
			t.Fatalf("tree %s: %s %v", oid, kind, err)
		}
		tree := &object.Tree{}
		gitOracleRoundTrip(t, plumbing.TreeObject, content, tree)
		for _, entry := range tree.Entries {
			if entry.Mode != filemode.Dir {
				continue
			}
			walkTree(sidecar.EvsGitOid(entry.Hash))
		}
	}
	commits := 0
	for at := tip; at != nil; {
		kind, content, err := objects.ReadGitObject(context.Background(), *at)
		if err != nil || kind != "commit" {
			t.Fatalf("commit %s: %s %v", at, kind, err)
		}
		commit := &object.Commit{}
		gitOracleRoundTrip(t, plumbing.CommitObject, content, commit)
		if commit.Committer.Email != sidecar.SidecarCommitterEmail(committer.ClientId) || commit.Committer.Name != "agent one" {
			t.Fatalf("the committer reads %+v", commit.Committer)
		}
		walkTree(sidecar.EvsGitOid(commit.TreeHash))
		commits += 1
		if len(commit.ParentHashes) == 0 {
			break
		}
		parent := sidecar.EvsGitOid(commit.ParentHashes[0])
		at = &parent
	}
	if commits != 3 {
		t.Fatalf("the history holds %d commits, want 3 after the amend", commits)
	}
}

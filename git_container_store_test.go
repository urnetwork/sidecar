//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http && !windows

// The store inside a container (DESIGN-COMPUTE §52.2's enclave row, D-JJ-1; JJ-11), its worktrees and it reached through
// workers' pipes alone and read back by stock git.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

// The loose objects of a repository on this host's disk.
func gitContainerTestLoose(t *testing.T, dir string) int {
	t.Helper()
	names, err := filepath.Glob(filepath.Join(dir, "objects", "??", "*"))
	if err != nil {
		t.Fatal(err)
	}
	return len(names)
}

// Two agents' worktrees in one container hold a repo's history once, in the container's store, which packs at its
// threshold; stock git reads each; a prune, which cannot look at the worktrees, removes nothing.
func TestContainerStoreHoldsHistoryOnce(t *testing.T) {
	ctx := t.Context()
	root := t.TempDir()
	storeRoot := filepath.Join(root, "stores")
	settings := gitStoreTestSettings(&gitStoreTestClock{now: time.Now()})
	settings.StoreLooseObjectCount = 1000
	repoId := NewId()
	storeDirectory := filepath.Join(storeRoot, repoId.String()+evsLocalBareRepoExtension)
	tainted := 0
	open := func(files *gitPipeFS, dir string, create bool) *GitRepository {
		t.Helper()
		var repository *GitRepository
		var err error
		if create {
			repository, err = InitGitRepository(ctx, &GitInitArgs{FileSystem: files, Settings: settings, Branch: "main"})
		} else {
			repository, err = OpenGitRepository(ctx, &GitOpenArgs{FileSystem: files, Settings: settings})
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := repository.borrowAt(files.storePlace(repoId), dir, true, func(context.Context) error { tainted += 1; return nil }); err != nil {
			t.Fatal(err)
		}
		return repository
	}
	worktree := func(name string) string {
		t.Helper()
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	checkout := func(repository *GitRepository, tip EvsGitOid) {
		t.Helper()
		if err := repository.objects.Admit(ctx, tip); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"refs/heads/main", "refs/remotes/origin/main"} {
			if err := repository.refs.Set(name, tip); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := repository.Reset(ctx, GitResetHard, "HEAD"); err != nil {
			t.Fatal(err)
		}
	}

	first, second := worktree("first"), worktree("second")
	tip, oids := EvsGitOid{}, []EvsGitOid{}
	testGitPipeStores(t, first, storeRoot, func(files *gitPipeFS) {
		repository := open(files, first, true)
		borrows, release, err := repository.holdStore(ctx)
		if err != nil || !borrows {
			t.Fatalf("the container has no store: %v", err)
		}
		writer, err := repository.objects.lent.writer()
		if err != nil {
			t.Fatal(err)
		}
		write := func(kind string, content []byte) (EvsGitOid, error) {
			return writer.Write(ctx, kind, bytes.NewReader(content), int64(len(content)))
		}
		var parent *EvsGitOid
		for at := range 8 {
			oid, written, err := gitStoreTestCommit(write, parent, "container", 1700000000+int64(at))
			if err != nil {
				t.Fatal(err)
			}
			parent, tip, oids = &oid, oid, append(oids, written...)
		}
		if err := writer.Finish(ctx); err != nil {
			t.Fatal(err)
		}
		release()
		if gitContainerTestLoose(t, storeDirectory) == 0 {
			t.Fatal("the fetch left nothing loose to pack")
		}
		checkout(repository, tip)
		if _, err := repository.objects.lent.upkeep(ctx, &gitStoreUpkeepArgs{}); err != nil {
			t.Fatal(err)
		}
		if err := repository.Close(); err != nil {
			t.Fatal(err)
		}
	})
	testGitPipeStores(t, second, storeRoot, func(files *gitPipeFS) {
		repository := open(files, second, true)
		checkout(repository, tip)
		if err := repository.Close(); err != nil {
			t.Fatal(err)
		}
	})
	if tainted == 0 {
		t.Fatal("history the worktree's refs did not reach was read with no taint")
	}
	if loose := gitContainerTestLoose(t, storeDirectory); loose != 0 {
		t.Fatalf("%d objects are loose past the threshold", loose)
	}
	for _, dir := range []string{first, second} {
		if own := gitContainerTestLoose(t, filepath.Join(dir, ".git")); own != 0 {
			t.Fatalf("%s keeps %d objects of its own", filepath.Base(dir), own)
		}
		gitStock(t, dir, "fsck", "--full", "--strict", "--no-dangling")
		if status := gitStock(t, dir, "status", "--porcelain"); status != "" {
			t.Fatalf("stock git's status of %s: %s", filepath.Base(dir), status)
		}
	}

	// another call's lock is waited for, then answered
	testGitPipeStores(t, first, storeRoot, func(holding *gitPipeFS) {
		held := open(holding, first, false)
		defer held.Close()
		if err := held.objects.lent.lock(ctx, true); err != nil {
			t.Fatal(err)
		}
		testGitPipeStores(t, second, storeRoot, func(files *gitPipeFS) {
			settings.StoreLockTimeout = 0
			repository := open(files, second, false)
			defer repository.Close()
			if err := repository.objects.lent.lock(ctx, false); !errors.Is(err, ErrGitStoreBusy) {
				t.Fatalf("a lock beside an exclusive one: %v", err)
			}
		})
	})
	testGitPipeStores(t, first, storeRoot, func(files *gitPipeFS) {
		repository := open(files, first, false)
		defer repository.Close()
		if _, err := repository.objects.lent.upkeep(ctx, &gitStoreUpkeepArgs{prune: true, now: true}); err == nil {
			t.Fatal("a container's store was pruned by a host that cannot look at its worktrees")
		}
	})
	gitStoreTestHolds(t, storeDirectory, settings, slices.Compact(oids), "after the prune")
}

// A call reaches the one store it opened by its repo's id, and nothing beside it.
func TestContainerStoreIsOneRepos(t *testing.T) {
	root := t.TempDir()
	dir, storeRoot := filepath.Join(root, "worktree"), filepath.Join(root, "stores")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	testGitPipeStores(t, dir, storeRoot, func(files *gitPipeFS) {
		if _, err := files.lstat("HEAD", true); !errors.Is(err, errGitPipe) || errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a store's file before the store: %v", err)
		}
		if stands, err := files.storePlace(NewId()).stands(); err != nil || stands {
			t.Fatalf("a store nobody made stands: %v", err)
		}
		if _, err := os.Lstat(storeRoot); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("asking made the stores' directory: %v", err)
		}
		if err := files.send(&gitPipeFrame{Op: "store", Name: "elsewhere", Exclusive: true}); err == nil {
			t.Fatal("a store under a name that is no repo's id")
		}
	})
	for _, frame := range []*gitPipeFrame{
		{Op: "store", Name: "../x"}, {Op: "store", Name: "a/b"}, {Op: "readat", Handle: 1, Count: 1, Offset: -1},
		{Op: "readat", Handle: 1, Count: gitPipeChunk + 1}, {Op: "writeat", Handle: 1, Data: []byte("a"), Offset: gitPipeOffsetLimit + 1},
		{Op: "truncate", Handle: 1, Offset: -1}, {Op: "lock"}, {Op: "settime", Name: "../x"}, {Op: "statfile", Name: "file"},
	} {
		if frame.valid() {
			t.Errorf("accepted %+v", frame)
		}
	}
}

// A worktree's file system on a full disk.
type gitTestFullContainerFileSystem struct {
	GitFileSystem
}

// See GitFileSystem: no room for a file more.
func (self *gitTestFullContainerFileSystem) Create(name string, perm fs.FileMode, exclusive bool) (GitFile, error) {
	return nil, &fs.PathError{Op: "open", Path: "/a/path/of/the/container/" + name, Err: syscall.ENOSPC}
}

// A container's full disk reaches the host as that alone, and as nothing the container words itself; the pipe goes on.
func TestGitContainerPipeNamesFullDisk(t *testing.T) {
	files, closeFiles, err := NewGitOsFileSystem(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan error, 1)
	go func() {
		defer server.Close()
		done <- serveGitPipe(&gitTestFullContainerFileSystem{GitFileSystem: files}, nil, server, server)
	}()
	pipe := &gitPipeFS{in: client, out: client, ctx: t.Context(), fileCount: DefaultGitSettings().FileCount}
	if _, err := pipe.Create("a.txt", 0o644, false); err != ErrGitDiskFull || gitNothingAdded(err).Error() != gitStoreTestFullDisk {
		t.Fatalf("a create on a full disk: %v", err)
	}
	if entries, err := pipe.ReadDir("."); err != nil || len(entries) != 0 {
		t.Fatalf("after a full disk: %v: %v", entries, err)
	}
	if err := pipe.send(&gitPipeFrame{Op: "finish"}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

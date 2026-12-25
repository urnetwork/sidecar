//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// Which damage gives a branch up: that of its own history alone.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// A branch is given up only where git finds an object of its own history gone or broken: not for an old commit of an odd
// form, another branch, a commit-graph that git makes again, or a file that may not be opened now.
func TestEvsLocalDamagedIsOfTheBranchsOwnHistory(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	from := left.receiver.mount
	blob := strings.TrimSpace(evsTestGit(t, from.BareDir, "rev-parse", "refs/heads/main:edit.txt"))
	tree := strings.TrimSpace(evsTestGit(t, from.BareDir, "rev-parse", "refs/heads/main^{tree}"))
	// git fsck finds this whichever branch it is asked about, though no word of it is on that branch
	breakOther := func(mount *EvsLocalRepo) error {
		other := strings.TrimSpace(evsTestGit(t, mount.BareDir, "hash-object", "-w", "HEAD"))
		evsTestGit(t, mount.BareDir, "update-ref", "refs/ur/other", other)
		evsTestGit(t, mount.BareDir, "repack", "-adq")
		return evsTestBreakInPack(t, mount.BareDir, other)
	}
	for _, c := range []struct {
		name string
		// what befalls a copy of the mount's repository, and the branch's tip after it where that moved
		befalls func(mount *EvsLocalRepo, file func(oid string) string) (*EvsGitOid, error)
		damaged bool
		// neither can be told now
		waits bool
	}{
		{name: "nothing", befalls: func(*EvsLocalRepo, func(string) string) (*EvsGitOid, error) { return nil, nil }},
		{name: "a commit of a time zone no clock has", befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			text := "tree " + tree + "\nparent " + left.tip.String() + "\nauthor a <a@a.example> 1 +051800\ncommitter a <a@a.example> 1 +051800\n\nold\n"
			out, err := mount.git.RunWith(t.Context(), &EvsGitRunArgs{Dir: mount.BareDir, Input: strings.NewReader(text),
				Args: []string{"hash-object", "-t", "commit", "-w", "--stdin", "--literally"}})
			if err != nil {
				return nil, err
			}
			tip, err := evsGitOidDecodeHex([]byte(strings.TrimSpace(string(out))))
			return &tip, err
		}},
		{name: "another branch's commit gone", befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			return nil, os.WriteFile(filepath.Join(mount.BareDir, "refs", "heads", "gone"), []byte(strings.Repeat("12", 20)+"\n"), 0o600)
		}},
		{name: "a broken commit-graph", befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			evsTestGit(t, mount.BareDir, "commit-graph", "write", "--reachable")
			path := filepath.Join(mount.BareDir, "objects", "info", "commit-graph")
			graph, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			graph[len(graph)-1] ^= 1
			return nil, errors.Join(os.Chmod(path, 0o600), os.WriteFile(path, graph, 0o600))
		}},
		{name: "a file that may not be opened", waits: true, befalls: func(_ *EvsLocalRepo, file func(string) string) (*EvsGitOid, error) {
			return nil, os.Chmod(file(blob), 0)
		}},
		{name: "a file gone", damaged: true, befalls: func(_ *EvsLocalRepo, file func(string) string) (*EvsGitOid, error) {
			return nil, os.Remove(file(blob))
		}},
		{name: "a file emptied", damaged: true, befalls: func(_ *EvsLocalRepo, file func(string) string) (*EvsGitOid, error) {
			return nil, os.WriteFile(file(blob), nil, 0o600)
		}},
		{name: "the tip gone", damaged: true, befalls: func(_ *EvsLocalRepo, file func(string) string) (*EvsGitOid, error) {
			return nil, os.Remove(file(left.tip.String()))
		}},
		{name: "a file broken inside a pack", damaged: true, befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			evsTestGit(t, mount.BareDir, "repack", "-adq")
			return nil, evsTestBreakInPack(t, mount.BareDir, blob)
		}},
		{name: "a file broken inside a pack that git streams for its size", damaged: true, befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			evsTestGit(t, mount.BareDir, "config", "core.bigFileThreshold", "1")
			evsTestGit(t, mount.BareDir, "repack", "-adq")
			return nil, evsTestBreakInPack(t, mount.BareDir, blob)
		}},
		{name: "that file, which crashes the git that finds it", damaged: true, befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			evsTestGit(t, mount.BareDir, "repack", "-adq")
			mount.git = evsTestGitFailingOnce(t, "fsck", "echo 'error: packed "+blob+" from a pack is corrupt' >&2; kill -9 $$")
			return nil, evsTestBreakInPack(t, mount.BareDir, blob)
		}},
		{name: "that file, which crashes the git that reads it", damaged: true, befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			evsTestGit(t, mount.BareDir, "repack", "-adq")
			mount.git = evsTestGitFailingOnce(t, "rev-list", "echo 'error: hash mismatch "+blob+"' >&2; kill -9 $$")
			return nil, evsTestBreakInPack(t, mount.BareDir, blob)
		}},
		{name: "a git that the system ends as it looks", waits: true, befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			mount.git = evsTestGitFailingOnce(t, "fsck", "kill -9 $$")
			return nil, nil
		}},
		{name: "no memory to read it with, beside another branch's file broken inside a pack", waits: true, befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			mount.git = evsTestGitFailingOnce(t, "rev-list", "echo 'fatal: Out of memory, malloc failed (tried to allocate 8 bytes)' >&2; exit 128")
			return nil, breakOther(mount)
		}},
		{name: "no open file to read it with, which git tells of beside a mismatch and goes on, beside another branch's file broken inside a pack", waits: true, befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			mount.git = evsTestGitFailingOnce(t, "rev-list", "echo 'error: unable to open the object: Too many open files' >&2; echo 'error: hash mismatch "+blob+"' >&2; exit 0")
			return nil, breakOther(mount)
		}},
		{name: "another branch's file broken inside a pack", befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			return nil, breakOther(mount)
		}},
		{name: "a read that failed for a moment", befalls: func(mount *EvsLocalRepo, _ func(string) string) (*EvsGitOid, error) {
			mount.git = evsTestGitFailingOnce(t, "fsck", "exit 2")
			return nil, nil
		}},
		{name: "the tip overwritten", damaged: true, befalls: func(_ *EvsLocalRepo, file func(string) string) (*EvsGitOid, error) {
			return nil, os.WriteFile(file(left.tip.String()), []byte("no object of git's"), 0o600)
		}},
	} {
		if c.waits && os.Geteuid() == 0 {
			// no file is closed to root
			continue
		}
		bareDir := filepath.Join(t.TempDir(), "repo.git")
		if err := os.CopyFS(bareDir, os.DirFS(from.BareDir)); err != nil {
			t.Fatal(err)
		}
		mount := &EvsLocalRepo{RepoId: from.RepoId, BareDir: bareDir, locks: NewEvsRefLocks(from.git.settings, nil), git: from.git}
		tip, err := c.befalls(mount, func(oid string) string { return filepath.Join(bareDir, "objects", oid[:2], oid[2:]) })
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if tip == nil {
			tip = &left.tip
		}
		damaged, err := mount.damaged(t.Context(), "refs/heads/main", *tip)
		if damaged != c.damaged || c.waits != (err != nil) {
			t.Errorf("%s: damaged %t, %v", c.name, damaged, err)
		}
		if err != nil && strings.Contains(err.Error(), bareDir) {
			t.Errorf("%s: the error names a path: %v", c.name, err)
		}
	}
}

// Breaks one object of the one pack that bareDir holds, as a disk that lost a sector does.
func evsTestBreakInPack(t *testing.T, bareDir string, oid string) error {
	t.Helper()
	packs, err := filepath.Glob(filepath.Join(bareDir, "objects", "pack", "*.pack"))
	if err != nil || len(packs) != 1 {
		t.Fatalf("the packs are %v, %v", packs, err)
	}
	for _, line := range strings.Split(evsTestGit(t, bareDir, "verify-pack", "-v", packs[0]), "\n") {
		// oid, type, size, size in the pack, offset
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != oid {
			continue
		}
		offset, err := strconv.Atoi(fields[4])
		if err != nil {
			return err
		}
		pack, err := os.ReadFile(packs[0])
		if err != nil {
			return err
		}
		// past the object's own header and its stream's
		pack[offset+4] ^= 0xff
		return errors.Join(os.Chmod(packs[0], 0o600), os.WriteFile(packs[0], pack, 0o600))
	}
	return errors.New("the pack does not hold the object")
}

// A branch broken inside a pack, as most of a mount's objects are kept, stays and holds up nothing: no pass would ever bring
// it, and the changes of its repo waited behind it without end.
func TestEvsQueueOfALeftDeviceKeepsABranchBrokenInsideAPack(t *testing.T) {
	own, _ := newEvsTestImporter(t)
	left := newEvsTestLeftPush(t, map[string]string{"edit.txt": "waiting"}, own)
	left.leave(t)
	bareDir := left.receiver.mount.BareDir
	blob := strings.TrimSpace(evsTestGit(t, bareDir, "rev-parse", "refs/heads/main:edit.txt"))
	evsTestGit(t, bareDir, "repack", "-adq")
	if err := evsTestBreakInPack(t, bareDir, blob); err != nil {
		t.Fatal(err)
	}
	if taken, stays, err := left.take(t); err != nil || !taken || stays != 1 {
		t.Errorf("taken %t, %v, and %d pushes stay", taken, err, stays)
	}
	left.says(t, "a branch broken inside a pack", "", "")
}

// While a branch's history is read no gc of the mount takes a pack from under git, which would call its objects gone.
func TestEvsLocalGcWaitsWhileABranchIsJudged(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "judging")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	mount := newEvsTestReceiver(t, newEvsTestPublisher(t)).mount
	mount.git = evsTestGitFailingOnce(t, "fsck", "read line < '"+fifo+"'; exit 0")
	judged := make(chan error, 1)
	go func() {
		damaged, err := mount.damaged(t.Context(), "refs/heads/main", EvsGitOid{1})
		if damaged {
			err = errors.Join(err, errors.New("the branch counts as damaged"))
		}
		judged <- err
	}()
	// opens once git reads it
	reading := make(chan *os.File, 1)
	go func() {
		file, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			t.Error(err)
		}
		reading <- file
	}()
	var file *os.File
	select {
	case err := <-judged:
		t.Fatalf("the branch was judged without git: %v", err)
	case file = <-reading:
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if release, err := mount.locks.LockUpkeepExclusive(ended); err == nil {
		release()
		t.Error("a gc may start while git reads the branch's history")
	}
	if _, err := file.WriteString("on\n"); err != nil {
		t.Error(err)
	}
	file.Close()
	if err := <-judged; err != nil {
		t.Error(err)
	}
}

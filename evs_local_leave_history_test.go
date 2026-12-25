//go:build !sidecar_http && !sidecar_page && !ios_extension && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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

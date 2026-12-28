//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// ur rg in a sparse clone on evsgit's world (DESIGN-COMPUTE §32.4's Worktrees, §13.6; rg_sparse.go): the terminal's
// search through the daemon's files.rg_sparse, over what stock git pushed.

package sidecar_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// Runs ur rg in dir as a caller of pid, answering the requests it made of the daemon besides.
func rgSparseWorldSearch(t *testing.T, network sidecar.DaemonGitNetwork, pid int64, dir string, args ...string) (*sidecar.RgResult, []*sidecar.DaemonRgSparseParams) {
	t.Helper()
	method := sidecar.DaemonRgSparseMethod(&sidecar.DaemonGitBackends{
		Network: func(call *sidecar.DaemonCall, name string) (sidecar.DaemonGitNetwork, error) { return network, nil },
	})
	asked := []*sidecar.DaemonRgSparseParams{}
	t.Chdir(dir)
	result, err := sidecar.RgLocal(t.Context(), &sidecar.RgArgs{Args: args}, func(ctx context.Context, params *sidecar.DaemonRgSparseParams, result *sidecar.DaemonRgSparseResult) error {
		asked = append(asked, params)
		encoded, err := json.Marshal(params)
		if err != nil {
			return err
		}
		reply, err := method.Handler(ctx, &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{PeerPid: pid}, Params: encoded})
		if err != nil {
			return err
		}
		*result = *reply.(*sidecar.DaemonRgSparseResult)
		return nil
	})
	if err != nil {
		t.Fatalf("ur rg %q: %v", args, err)
	}
	return result, asked
}

// A search below a path the clone left out fetches that path's files and no other, answers as a full clone would, and
// needs nothing of the daemon the second time.
func TestRgSparseCloneFetchesWhatItSearches(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "tree", map[string]*string{
		"docs/a.md": evsgit.Text("a needle\n"), "src/main.go": evsgit.Text("package main // needle\n"),
		"src/util/u.go": evsgit.Text("package util // needle\n"), "README": evsgit.Text("readme\n"),
	})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	repository, _, worktree, _ := gitWorldClone(t, world, bundled, "main", "docs")
	network := &gitDaemonNetwork{device: bundled, store: newGitMemoryStore()}
	result, asked := rgSparseWorldSearch(t, network, 4242, worktree, "needle", "src/util", "docs")
	if result.ExitCode != 0 || result.Text != "src/util/u.go:package util // needle\ndocs/a.md:a needle\n" {
		t.Fatalf("the search: %q (exit %d)", result.Text, result.ExitCode)
	}
	if len(asked) == 0 || len(network.tainted()) != 0 {
		t.Fatalf("asked %d times, tainted %v", len(asked), network.tainted())
	}
	objects := repository.Objects()
	for content, want := range map[string]bool{"package util // needle\n": true, "package main // needle\n": false, "readme\n": false} {
		if oid := gitWorldBlobOid(t, writer, dir, content); objects.Local(oid) != want || objects.Promised(oid) == want {
			t.Fatalf("%q: held %v, promised %v after the search", content, objects.Local(oid), objects.Promised(oid))
		}
	}
	if result, asked := rgSparseWorldSearch(t, network, 4242, worktree, "needle", "src/util"); result.ExitCode != 0 || len(asked) != 0 {
		t.Fatalf("the second search asked %d times: %q", len(asked), result.Text)
	}
	// ur git still reads the worktree as clean: nothing was checked out
	run, _ := gitDaemonMethods(t, network)
	if status := gitDaemonRun(t, run, 4242, worktree, "status", "-s"); status.ExitCode != 0 || status.Stdout != "" {
		t.Fatalf("status after the search: %d %q %q", status.ExitCode, status.Stdout, status.Stderr)
	}
}

// What an untrusted push brought taints the caller's runs before its bytes land, and a caller whose process the daemon
// cannot read gets none of them.
func TestRgSparseCloneTaintsBeforeItReads(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "base", map[string]*string{"docs/a.md": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the base: %s", out)
	}
	if _, err := writer.Client.Repo(world.RepoId()).WriteAtTip(t.Context(), &sidecar.EvsWriteAtTipArgs{
		Path: "web/page.txt", Content: strings.NewReader("needle from the web\n"), Message: "a tainted run's write", Tainted: true,
	}); err != nil {
		t.Fatalf("the tainted run's write: %v", err)
	}
	_, _, worktree, _ := gitWorldClone(t, world, bundled, "main", "docs")
	network := &gitDaemonNetwork{device: bundled, store: newGitMemoryStore()}
	unknown, _ := rgSparseWorldSearch(t, network, 0, worktree, "needle")
	if unknown.ExitCode != 2 || strings.Contains(unknown.Text+unknown.Errors, "from the web") ||
		!strings.Contains(unknown.Errors, "[sidecar] 1 file of a sparse clone is not fetched") || len(network.tainted()) != 0 {
		t.Fatalf("a caller the daemon cannot name: %q, %q (exit %d), tainted %v", unknown.Text, unknown.Errors, unknown.ExitCode, network.tainted())
	}
	result, _ := rgSparseWorldSearch(t, network, 4242, worktree, "needle")
	if result.ExitCode != 0 || result.Text != "web/page.txt:needle from the web\n" {
		t.Fatalf("the search: %q (exit %d)", result.Text, result.ExitCode)
	}
	if tainted := network.tainted(); len(tainted) == 0 || tainted[0] != 4242 {
		t.Fatalf("tainted %v", tainted)
	}
}

// The daemon answers for a sparse clone alone, and for no path its index does not list as left out.
func TestDaemonRgSparseRefusals(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "tree", map[string]*string{"docs/a.md": evsgit.Text("a\n"), "src/b.go": evsgit.Text("b\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the push: %s", out)
	}
	repository, _, worktree, _ := gitWorldClone(t, world, bundled, "main", "docs")
	network := &gitDaemonNetwork{device: bundled, store: newGitMemoryStore()}
	method := sidecar.DaemonRgSparseMethod(&sidecar.DaemonGitBackends{
		Network: func(call *sidecar.DaemonCall, name string) (sidecar.DaemonGitNetwork, error) { return network, nil },
	})
	var answer any
	ask := func(params *sidecar.DaemonRgSparseParams) error {
		encoded, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		answer, err = method.Handler(t.Context(), &sidecar.DaemonCall{Hello: &sidecar.DaemonHello{PeerPid: 4242}, Params: encoded})
		return err
	}
	// one past the size the search reads is told by its size alone, as its promise in the device's store states it
	oid := gitWorldBlobOid(t, writer, dir, "b\n")
	tooLarge := func() {
		t.Helper()
		if err := ask(&sidecar.DaemonRgSparseParams{Dir: worktree, Paths: []string{"src/b.go"}, Fetch: true, MaxByteCount: 1}); err != nil {
			t.Fatal(err)
		}
		if large := answer.(*sidecar.DaemonRgSparseResult).Large; len(large) != 1 || large["src/b.go"] != 2 {
			t.Fatalf("a file past the size: %v", large)
		}
	}
	if tooLarge(); gitWorldHolds(repository.Objects(), oid) {
		t.Fatal("a file past the size was fetched")
	}
	_, _, whole, _ := gitWorldClone(t, world, bundled, "main", "")
	groups := [][][]uint32{{{1}}}
	for name, params := range map[string]*sidecar.DaemonRgSparseParams{
		"a relative directory":      {Dir: filepath.Base(worktree), Paths: []string{"src/b.go"}, Fetch: true},
		"no path":                   {Dir: worktree, Fetch: true},
		"neither question nor work": {Dir: worktree, Paths: []string{"src/b.go"}},
		"both at once":              {Dir: worktree, Paths: []string{"src/b.go"}, Groups: groups, Fetch: true},
		"a full clone":              {Dir: whole, Paths: []string{"src/b.go"}, Fetch: true},
		"a directory of no clone":   {Dir: t.TempDir(), Paths: []string{"src/b.go"}, Groups: groups},
		"a size below nothing":      {Dir: worktree, Paths: []string{"src/b.go"}, Fetch: true, MaxByteCount: -1},
	} {
		if err := ask(params); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
	if err := ask(&sidecar.DaemonRgSparseParams{Dir: worktree, Paths: []string{"docs/a.md", "../outside", ".git/config"}, Fetch: true}); err != nil {
		t.Fatalf("paths the clone did not leave out: %v", err)
	}
	// and as the store holds it, since the full clone beside this one brought it there
	if tooLarge(); repository.Objects().Local(oid) {
		t.Fatal("a file nobody asked for, or one past the size, came into the worktree")
	}
	if err := ask(&sidecar.DaemonRgSparseParams{Dir: worktree, Paths: []string{"src/b.go"}, Fetch: true, MaxByteCount: 2}); err != nil || !repository.Objects().Local(oid) {
		t.Fatalf("a file of the size: %v", err)
	}
}

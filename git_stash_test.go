//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M14-01's stash tests on evsgit's world (DESIGN-COMPUTE §13.5's stash row; M14's exit): stashes are pushed and
// listed as stock git lists them; one is popped across a fetch and merge, keeping its base, its change landing on the
// remote's newer tip; one is dropped; and stock git reads the bundled git's stash back, its list equal and its own pop
// applying it.

package sidecar_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

func TestStashParity(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("1\n2\n3\n4\n5\n6\n"), "b.txt": evsgit.Text("b\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	porcelain := gitWorldPorcelain(t, bundled)
	porcelain.run("clone", gitWorldUrl(world))
	if nothing := porcelain.run("stash"); nothing.Stdout != "No local changes to save\n" {
		t.Fatalf("a stash of nothing said %q", nothing.Stdout)
	}
	// two stashes: a worktree change, then a staged one
	porcelain.write("a.txt", "one, stashed\n2\n3\n4\n5\n6\n")
	pushed := porcelain.run("stash", "push")
	if !strings.HasPrefix(pushed.Stdout, "Saved working directory and index state WIP on main: ") || !strings.HasSuffix(pushed.Stdout, " first\n") {
		t.Fatalf("stash push said %q", pushed.Stdout)
	}
	if porcelain.read("a.txt") != "1\n2\n3\n4\n5\n6\n" {
		t.Fatalf("the stash left a.txt as %q", porcelain.read("a.txt"))
	}
	porcelain.write("b.txt", "b, staged\n")
	porcelain.run("add", "b.txt")
	porcelain.run("stash")
	if status := porcelain.run("status", "--porcelain"); status.Stdout != "" {
		t.Fatalf("the worktree after two stashes: %q", status.Stdout)
	}
	list := porcelain.run("stash", "list").Stdout
	lines := strings.Split(strings.TrimSuffix(list, "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "stash@{0}: WIP on main: ") || !strings.HasPrefix(lines[1], "stash@{1}: WIP on main: ") {
		t.Fatalf("stash list reads %q", list)
	}
	// stock git reads the stashes back
	if stock := gitStock(t, porcelain.dir, "stash", "list"); stock != list {
		t.Fatalf("stock git's stash list:\n%s\nthe bundled git's:\n%s", stock, list)
	}
	if shown := gitStock(t, porcelain.dir, "stash", "show", "-p", "stash@{1}"); !strings.Contains(shown, "-1\n+one, stashed\n") {
		t.Fatalf("stock git shows the first stash as %q", shown)
	}
	gitStock(t, porcelain.dir, "fsck", "--no-dangling")

	// the newest dropped, then the remote moves and a fetch and merge bring it; the stash's base stays its own
	dropped := porcelain.run("stash", "drop")
	if !strings.HasPrefix(dropped.Stdout, "Dropped refs/stash@{0} (") {
		t.Fatalf("stash drop said %q", dropped.Stdout)
	}
	writer.Commit(dir, "the writer's", map[string]*string{"a.txt": evsgit.Text("1\n2\n3\n4\n5\nsix, writer\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's second push: %s", out)
	}
	if pulled := porcelain.run("pull"); !strings.Contains(pulled.Stdout, "Fast-forward") {
		t.Fatalf("the pull said %q", pulled.Stdout)
	}
	popped := porcelain.run("stash", "pop")
	if !strings.Contains(popped.Stdout, "Changes not staged for commit:") || !strings.Contains(popped.Stdout, "Dropped refs/stash@{0} (") {
		t.Fatalf("stash pop said %q", popped.Stdout)
	}
	if got := porcelain.read("a.txt"); got != "one, stashed\n2\n3\n4\n5\nsix, writer\n" {
		t.Fatalf("the pop across the fetch left a.txt as %q", got)
	}
	if remaining := porcelain.run("stash", "list"); remaining.Stdout != "" {
		t.Fatalf("stash list after the pop: %q", remaining.Stdout)
	}
	// a stash the bundled git makes, stock git pops
	porcelain.run("stash")
	gitStock(t, porcelain.dir, "stash", "pop")
	if got := porcelain.read("a.txt"); got != "one, stashed\n2\n3\n4\n5\nsix, writer\n" {
		t.Fatalf("stock git's pop of the bundled git's stash left a.txt as %q", got)
	}
	if none := porcelain.try("stash", "drop"); none.ExitCode != 1 || none.Stderr != "No stash entries found.\n" {
		t.Fatalf("a drop with nothing stashed: %d %q", none.ExitCode, none.Stderr)
	}
}

// A pop that conflicts with what HEAD took since answers as stock git's does, its markers labeled as git's stash labels
// them, the stash kept, and the worktree and index alike.
func TestStashPopConflictMatchesStock(t *testing.T) {
	stockDir := filepath.Join(t.TempDir(), "stock")
	if err := os.MkdirAll(stockDir, 0o755); err != nil {
		t.Fatal(err)
	}
	bundledDir, fileSystem := gitWorldWorktree(t)
	for _, dir := range []string{stockDir, bundledDir} {
		gitMergeStock(t, dir, gitMergeCorpusTime, "init", "-q")
		gitMergePlay(t, dir, "write a.txt \"1\\n2\\n3\\n\"\ngit add -A\ngit commit -q -m base\nwrite a.txt \"1\\nstashed\\n3\\n\"")
	}
	gitMergeStock(t, stockDir, gitMergeCorpusTime, "stash")
	if pushed := gitMergeBundled(t, fileSystem, bundledDir, gitMergeCorpusTime, "stash"); pushed.ExitCode != 0 {
		t.Fatalf("the bundled git's stash: %s", pushed.Stderr)
	}
	for _, dir := range []string{stockDir, bundledDir} {
		gitMergePlay(t, dir, "write a.txt \"1\\nupstream\\n3\\n\"\ngit commit -q -a -m upstream")
	}
	stdout, _, exit := gitMergeStock(t, stockDir, gitMergeCorpusTime, "-c", "merge.conflictStyle=diff3", "stash", "pop")
	result := gitMergeBundled(t, fileSystem, bundledDir, gitMergeCorpusTime, "stash", "pop")
	if result.Stdout != stdout || result.ExitCode != exit {
		t.Fatalf("a conflicting pop:\n--- stock git (%d)\n%s--- bundled git (%d)\n%s%s", exit, stdout, result.ExitCode, result.Stdout, result.Stderr)
	}
	stockText, err := os.ReadFile(filepath.Join(stockDir, "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	// an older git (2.34 among them) names the base by what it is, not by whose it is
	stockText = bytes.ReplaceAll(stockText, []byte("||||||| constructed merge base\n"), []byte("||||||| Stash base\n"))
	if bundledText, err := os.ReadFile(filepath.Join(bundledDir, "a.txt")); err != nil || string(bundledText) != string(stockText) {
		t.Fatalf("a.txt reads %q, stock git's %q: %v", bundledText, stockText, err)
	}
	if !strings.Contains(string(stockText), "<<<<<<< Updated upstream\n") || !strings.Contains(string(stockText), ">>>>>>> Stashed changes\n") {
		t.Fatalf("the conflict's labels: %q", stockText)
	}
	if list := gitMergeBundled(t, fileSystem, bundledDir, gitMergeCorpusTime, "stash", "list"); !strings.HasPrefix(list.Stdout, "stash@{0}: WIP on main: ") {
		t.Fatalf("the conflicting pop dropped its stash: %q", list.Stdout)
	}
}

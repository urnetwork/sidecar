//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-05's reset tests (DESIGN-COMPUTE §13.5's reset row): --hard says first that it loses only unpushed work,
// --mixed keeps the worktree and lists what differs, --soft moves the branch alone; stock git's status agrees.

package sidecar_test

import (
	"strings"
	"testing"
)

// reset --hard says first that it loses only unpushed work, then sets the index and worktree to the commit; --mixed
// keeps the worktree and lists what differs; --soft moves the branch alone.
func TestResetHardWarnsFirst(t *testing.T) {
	porcelain := newGitPorcelain(t)
	porcelain.run("init")
	porcelain.write("a.txt", "one\n")
	porcelain.run("add", "-A")
	porcelain.run("commit", "-m", "first")
	porcelain.write("a.txt", "two\n")
	porcelain.write("b.txt", "bee\n")
	porcelain.run("add", "-A")
	porcelain.run("commit", "-m", "second")
	porcelain.write("a.txt", "a local change\n")
	hard := porcelain.run("reset", "--hard", "HEAD~1")
	if !strings.HasPrefix(hard.Stderr, "warning: reset --hard") || !strings.Contains(hard.Stderr, "only work not yet pushed") {
		t.Fatalf("reset --hard said %q first", hard.Stderr)
	}
	if !strings.HasPrefix(hard.Stdout, "HEAD is now at ") || !strings.HasSuffix(hard.Stdout, " first\n") {
		t.Fatalf("reset --hard printed %q", hard.Stdout)
	}
	if porcelain.read("a.txt") != "one\n" || porcelain.read("b.txt") != "<missing>" {
		t.Fatalf("after reset --hard: a %q, b %q", porcelain.read("a.txt"), porcelain.read("b.txt"))
	}
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != "" {
		t.Fatalf("stock git's status after reset --hard: %q", status)
	}
	porcelain.write("a.txt", "changed again\n")
	porcelain.run("add", "a.txt")
	porcelain.run("commit", "-m", "third")
	mixed := porcelain.run("reset", "HEAD~1")
	if mixed.Stdout != "Unstaged changes after reset:\nM\ta.txt\n" || mixed.Stderr != "" {
		t.Fatalf("reset --mixed printed %q %q", mixed.Stdout, mixed.Stderr)
	}
	porcelain.run("add", "a.txt")
	porcelain.run("commit", "-m", "third again")
	if soft := porcelain.run("reset", "--soft", "HEAD~1"); soft.Stdout != "" {
		t.Fatalf("reset --soft printed %q", soft.Stdout)
	}
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != "M  a.txt\n" {
		t.Fatalf("stock git's status after reset --soft: %q", status)
	}
}

//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-05's add, rm and mv tests (DESIGN-COMPUTE §13.5's add, rm and mv row): paths, -A and -u staged as stock git
// stages them, an ignored path refused, rm and mv as stock git's own status confirms.

package sidecar_test

import (
	"strings"
	"testing"
)

// add stages paths, -A every change, -u tracked ones, and refuses an ignored path; rm and mv change the index as
// stock git's would, which its own status confirms.
func TestAddRmMv(t *testing.T) {
	porcelain := newGitPorcelain(t)
	porcelain.run("init")
	porcelain.write(".gitignore", "*.log\n")
	porcelain.write("a.txt", "a\n")
	porcelain.write("dir/b.txt", "b\n")
	porcelain.run("add", ".gitignore", "a.txt")
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != "A  .gitignore\nA  a.txt\n?? dir/\n" {
		t.Fatalf("after add of two paths: %q", status)
	}
	porcelain.run("add", "dir")
	porcelain.write("debug.log", "ignored\n")
	ignored := porcelain.try("add", "debug.log")
	if ignored.ExitCode != 1 || !strings.Contains(ignored.Stderr, "The following paths are ignored by one of your .gitignore files:\ndebug.log\n") {
		t.Fatalf("add of an ignored path: %d %q", ignored.ExitCode, ignored.Stderr)
	}
	porcelain.run("commit", "-m", "first")
	porcelain.write("a.txt", "a, changed\n")
	porcelain.write("new.txt", "new\n")
	porcelain.run("add", "-u")
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != "M  a.txt\n?? new.txt\n" {
		t.Fatalf("after add -u: %q", status)
	}
	porcelain.run("add", "-A")
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != "M  a.txt\nA  new.txt\n" {
		t.Fatalf("after add -A: %q", status)
	}
	porcelain.run("commit", "-m", "second")
	removed := porcelain.run("rm", "--cached", "new.txt")
	if removed.Stdout != "rm 'new.txt'\n" || porcelain.read("new.txt") != "new\n" {
		t.Fatalf("rm --cached: %q, the file %q", removed.Stdout, porcelain.read("new.txt"))
	}
	porcelain.write("a.txt", "a, changed locally\n")
	if refused := porcelain.try("rm", "a.txt"); refused.ExitCode != 1 {
		t.Fatalf("rm of a changed file: %d %q", refused.ExitCode, refused.Stderr)
	}
	porcelain.run("restore", "a.txt")
	if recursive := porcelain.try("rm", "dir"); recursive.ExitCode != 128 {
		t.Fatalf("rm of a directory without -r: %d %q", recursive.ExitCode, recursive.Stderr)
	}
	porcelain.run("rm", "-r", "dir")
	porcelain.run("mv", "a.txt", "moved.txt")
	if status := gitStock(t, porcelain.dir, "status", "--porcelain"); status != "D  dir/b.txt\nR  a.txt -> moved.txt\nD  new.txt\n?? new.txt\n" {
		t.Fatalf("after rm and mv: %q", status)
	}
}

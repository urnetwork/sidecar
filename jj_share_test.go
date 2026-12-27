//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar_test

// ur jj's share row on evsgit's world (DESIGN-THIRD-PASS.md 52.4): what it pushes a stock git device reads with its change
// ids, what that device pushes it takes in, and neither side's work is written over.

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// ur jj over a clone the bundled git made.
type jjShareTest struct {
	*gitPorcelain
}

func (self *jjShareTest) try(args ...string) *sidecar.GitResult {
	self.t.Helper()
	return sidecar.GitRun(self.t.Context(), &sidecar.GitRunArgs{
		FileSystem: self.fileSystem, Dir: self.dir, Settings: self.settings, Args: args, Jj: true, Committer: self.committer, Connect: self.connect,
	})
}

// Runs what has to succeed, answering all it says.
func (self *jjShareTest) must(args ...string) string {
	self.t.Helper()
	result := self.try(args...)
	if result.ExitCode != 0 {
		self.t.Fatalf("ur jj %q answered %d: %s%s", args, result.ExitCode, result.Stdout, result.Stderr)
	}
	return result.Stdout + result.Stderr
}

// Runs what has to be refused with want in the answer.
func (self *jjShareTest) refused(want string, args ...string) {
	self.t.Helper()
	if result := self.try(args...); result.ExitCode == 0 || !strings.Contains(result.Stderr, want) {
		self.t.Fatalf("ur jj %q answered %d, not a refusal with %q: %s%s", args, result.ExitCode, want, result.Stdout, result.Stderr)
	}
}

// Holds an answer to the texts it must have.
func (self *jjShareTest) says(answer string, wants ...string) {
	self.t.Helper()
	for _, want := range wants {
		if !strings.Contains(answer, want) {
			self.t.Fatalf("the answer lacks %q:\n%s", want, answer)
		}
	}
}

func TestJjShare(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("1\n2\n3\n"), "b.txt": evsgit.Text("b\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's first push: %s", out)
	}
	test := &jjShareTest{gitPorcelain: gitWorldPorcelain(t, bundled)}
	test.run("clone", gitWorldUrl(world))

	// what origin's main holds may not be rewritten, and a change starts on it
	test.says(test.must("status"), "The working copy has no changes", "main | first")
	test.refused("is immutable", "describe", "main", "-m", "renamed")
	test.write("c.txt", "c\n")
	test.must("commit", "-m", "add c")
	test.must("bookmark", "create", "topic", "-r", "@-")
	test.says(test.must("log", "-r", "main..@"), "topic", "add c")

	// what evs has of a branch once it was asked, "" for none: a replay of a branch that evs hasn't is no fault
	held := func(branch string) string {
		t.Helper()
		if err := writer.Replay(branch); err != nil {
			t.Fatalf("the writer's replay of %s: %v", branch, err)
		}
		return writer.LocalRef("refs/heads/" + branch)
	}
	// a dry run sends nothing; the push is read by stock git, with the change's id
	test.says(test.must("git", "push", "-b", "topic", "--dry-run"), "not pushing")
	if tip := held("topic"); tip != "" {
		t.Fatalf("a dry run was pushed: topic is at %s", tip)
	}
	test.says(test.must("git", "push", "-b", "topic"), "Pushed to origin: topic")
	if held("topic") == "" {
		t.Fatal("the push of topic isn't in evs")
	}
	change := strings.Fields(test.must("log", "-r", "topic", "-G"))[0]
	fetch := func(branch string) string {
		t.Helper()
		if err := writer.Replay(branch); err != nil {
			t.Fatalf("the writer's replay of %s: %v", branch, err)
		}
		writer.MustGit(dir, "fetch", "-q", "origin")
		return writer.MustGit(dir, "cat-file", "commit", "origin/"+branch)
	}
	if commit := fetch("topic"); !strings.Contains(commit, "\nchange-id "+change) || !strings.Contains(commit, "\n\nadd c") {
		t.Fatalf("stock git reads\n%s", commit)
	}
	test.says(test.must("git", "push", "-b", "topic"), "Nothing changed")

	// what no one should get stays here
	test.write("d.txt", "d\n")
	test.must("new")
	test.must("bookmark", "create", "bare", "-r", "@-")
	test.refused("it has no description", "git", "push", "-b", "bare")
	test.must("bookmark", "delete", "bare")
	test.must("describe", "@-", "-m", "add d")
	test.says(test.must("git", "push", "-c", "@-"), "Creating bookmark push-", "Pushed to origin: push-")

	// a pushed commit written again is refused where it was pushed, and lands under another name
	test.must("describe", "topic", "-m", "add c, renamed")
	test.refused("was not moved", "git", "push", "-b", "topic")
	test.says(test.must("log", "-r", "topic"), "add c, renamed")
	test.must("bookmark", "create", "topic-2", "-r", "topic")
	test.must("git", "push", "-b", "topic-2")
	if commit := fetch("topic-2"); !strings.Contains(commit, "\nchange-id "+change) || !strings.Contains(commit, "\n\nadd c, renamed") {
		t.Fatalf("stock git reads\n%s", commit)
	}

	// the writer moves main: a fetch brings the bookmark along, and with work of its own there both are kept
	push := func(message string, files map[string]*string) {
		t.Helper()
		writer.Commit(dir, message, files)
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the writer's push of %s: %s", message, out)
		}
	}
	push("the writer's second", map[string]*string{"b.txt": evsgit.Text("b, writer\n")})
	test.says(test.must("git", "fetch"), "main@origin [updated]")
	test.says(test.must("bookmark", "list", "main"), "the writer's second")
	test.must("new", "main")
	test.write("a.txt", "one\n2\n3\n")
	test.must("commit", "-m", "mine on main")
	test.must("bookmark", "move", "main", "--to", "@-")
	push("the writer's third", map[string]*string{"b.txt": evsgit.Text("b, writer again\n")})
	test.refused("was not moved", "git", "push", "-b", "main")
	test.says(test.must("git", "fetch"), "each have commits the other has not")
	test.says(test.must("bookmark", "list", "main"), "mine on main", "@origin: ", "the writer's third")
	test.must("rebase", "-b", "main", "-d", "main@origin")
	test.must("git", "push", "-b", "main")
	if commit := fetch("main"); !strings.Contains(commit, "\n\nmine on main") {
		t.Fatalf("stock git reads\n%s", commit)
	}
	if held := writer.MustGit(dir, "show", "origin/main:a.txt", "origin/main:b.txt"); held != "one\n2\n3\nb, writer again\n" {
		t.Fatalf("main holds %q", held)
	}
	gitStock(t, dir, "fsck", "--strict", "--no-dangling")

	// an undo of the push takes back what is here, and what origin has stays known and can't be rewritten
	test.must("undo")
	test.refused("is immutable", "describe", "main@origin", "-m", "renamed")
	test.must("op", "restore", "@-")

	// two sides of one line are not sent
	test.must("new", "main", "-m", "left")
	test.write("a.txt", "left\n2\n3\n")
	test.must("new", "main", "-m", "right")
	test.write("a.txt", "right\n2\n3\n")
	left := strings.Fields(test.must("log", "-r", "main+ ~ @", "-G", "-n", "1"))[0]
	test.says(test.must("rebase", "-d", left), "unresolved conflicts")
	test.must("bookmark", "create", "torn")
	test.refused("it has conflicts", "git", "push", "-b", "torn")

	// a branch made elsewhere is followed only when asked to, and deleted ones go
	writer.Commit(dir, "beside", map[string]*string{"e.txt": evsgit.Text("e\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/other"); !ok {
		t.Fatalf("the writer's push of other: %s", out)
	}
	test.says(test.must("git", "fetch"), "other@origin [new]")
	if listed := test.must("bookmark", "list"); strings.Contains(listed, "other") {
		t.Fatalf("a branch nobody follows is listed:\n%s", listed)
	}
	test.refused("is immutable", "describe", "other@origin", "-m", "renamed")
	test.must("bookmark", "track", "other@origin")
	test.says(test.must("bookmark", "list"), "other: ")
	test.must("bookmark", "untrack", "other")
}

//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// GIT-M13-06's pull tests on evsgit's world (DESIGN-COMPUTE §13.4's push and pull rows; M13a's exit): a push meets a
// stale tip and is refused `(fetch first)`; pull fetches and merges three-way, cleanly once and with a conflict the agent
// resolves and commits once; the push after each lands, and a stock git device reads the merges back with HEAD and the
// remote's tip as parents, ours first, and a clean fsck.

package sidecar_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// The bundled git's porcelain on device's evs client over a fresh worktree, committing as device's client.
func gitWorldPorcelain(t *testing.T, device *evsgit.Device) *gitPorcelain {
	t.Helper()
	dir, fileSystem := gitWorldWorktree(t)
	settings := sidecar.DefaultGitSettings()
	settings.Clock = sidecartest.NewFakeClock(time.Unix(1767225600, 0))
	return &gitPorcelain{
		t: t, dir: dir, fileSystem: fileSystem, settings: settings,
		committer: &sidecar.GitCommitter{ClientId: device.ClientId, Name: device.Label},
		connect: func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
			return &sidecar.GitEvsArgs{Evs: device.Client, Directory: dir, Taint: func(ctx context.Context) error { return nil }}, nil
		},
	}
}

func TestStaleTipFetchMergePush(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("1\n2\n3\n4\n5\n6\n"), "b.txt": evsgit.Text("b\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's first push: %s", out)
	}
	porcelain := gitWorldPorcelain(t, bundled)
	porcelain.run("clone", gitWorldUrl(world))
	// stock git reads the bundled git's commits back from evs after each push
	readBack := func(round string) {
		t.Helper()
		if err := writer.Replay("main"); err != nil {
			t.Fatalf("%s: the writer's replay: %v", round, err)
		}
		writer.MustGit(dir, "pull", "-q", "--ff-only", "origin", "main")
		head := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD"))
		ours := strings.TrimSpace(porcelain.run("log", "-n", "1", "--format=%H").Stdout)
		if head != ours {
			t.Fatalf("%s: the writer reads main at %s, the bundled git pushed %s", round, head, ours)
		}
		gitStock(t, dir, "fsck", "--strict", "--no-dangling")
	}

	// round one: the writer moves main, the agent's push meets the stale tip, pull merges cleanly, the push lands
	writer.Commit(dir, "the writer's", map[string]*string{"a.txt": evsgit.Text("1\n2\n3\n4\n5\nsix, writer\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's second push: %s", out)
	}
	writersTip := strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD"))
	porcelain.write("a.txt", "one, agent\n2\n3\n4\n5\n6\n")
	porcelain.run("commit", "-a", "-m", "the agent's")
	agentsTip := strings.TrimSpace(porcelain.run("log", "-n", "1", "--format=%H").Stdout)
	refused := porcelain.try("push")
	if refused.ExitCode != 1 || !strings.Contains(refused.Stderr, " ! [rejected]        main -> main (fetch first)\n") {
		t.Fatalf("a push at a stale tip answered %d: %s", refused.ExitCode, refused.Stderr)
	}
	pulled := porcelain.run("pull")
	if !strings.Contains(pulled.Stdout, "Auto-merging a.txt\nMerge made by the 'ort' strategy.\n") {
		t.Fatalf("the pull's merge said:\n%s%s", pulled.Stdout, pulled.Stderr)
	}
	if porcelain.read("a.txt") != "one, agent\n2\n3\n4\n5\nsix, writer\n" {
		t.Fatalf("the merge left a.txt as %q", porcelain.read("a.txt"))
	}
	porcelain.run("push")
	readBack("round one")
	if got := strings.Fields(writer.MustGit(dir, "log", "-1", "--format=%P")); len(got) != 2 || got[0] != agentsTip || got[1] != writersTip {
		t.Fatalf("the merge's parents are %q, want the agent's %s then the writer's %s", got, agentsTip, writersTip)
	}
	if message := strings.TrimSpace(writer.MustGit(dir, "log", "-1", "--format=%s")); message != "Merge branch 'main' of "+gitWorldUrl(world) {
		t.Fatalf("the merge's message is %q", message)
	}

	// round two: both change one line; pull leaves a conflict whose theirs is the fetched commit; the agent resolves,
	// commits with the merge's own message, and pushes
	writer.Commit(dir, "the writer's three", map[string]*string{"a.txt": evsgit.Text("one, agent\n2\nthree, writer\n4\n5\nsix, writer\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's third push: %s", out)
	}
	writersTip = strings.TrimSpace(writer.MustGit(dir, "rev-parse", "HEAD"))
	porcelain.write("a.txt", "one, agent\n2\nthree, agent\n4\n5\nsix, writer\n")
	porcelain.run("commit", "-a", "-m", "the agent's three")
	agentsTip = strings.TrimSpace(porcelain.run("log", "-n", "1", "--format=%H").Stdout)
	if refused := porcelain.try("push"); refused.ExitCode != 1 {
		t.Fatalf("the second stale push answered %d", refused.ExitCode)
	}
	conflicted := porcelain.try("pull")
	if conflicted.ExitCode != 1 || !strings.Contains(conflicted.Stdout, "CONFLICT (content): Merge conflict in a.txt\nAutomatic merge failed; fix conflicts and then commit the result.\n") {
		t.Fatalf("the conflicted pull answered %d:\n%s%s", conflicted.ExitCode, conflicted.Stdout, conflicted.Stderr)
	}
	if text := porcelain.read("a.txt"); !strings.Contains(text, "<<<<<<< HEAD\nthree, agent\n||||||| ") || !strings.Contains(text, "=======\nthree, writer\n>>>>>>> "+writersTip+"\n") {
		t.Fatalf("the conflict reads:\n%s", text)
	}
	if push := porcelain.try("push"); push.ExitCode != 1 {
		// a push during the merge still pushes the branch's own tip, which the remote has moved past
		t.Fatalf("a push while the merge waits answered %d", push.ExitCode)
	}
	porcelain.write("a.txt", "one, agent\n2\nthree, both\n4\n5\nsix, writer\n")
	porcelain.run("add", "a.txt")
	porcelain.run("commit")
	porcelain.run("push")
	readBack("round two")
	if got := strings.Fields(writer.MustGit(dir, "log", "-1", "--format=%P")); len(got) != 2 || got[0] != agentsTip || got[1] != writersTip {
		t.Fatalf("the second merge's parents are %q, want the agent's %s then the writer's %s", got, agentsTip, writersTip)
	}
	if content := writer.MustGit(dir, "show", "HEAD:a.txt"); content != "one, agent\n2\nthree, both\n4\n5\nsix, writer\n" {
		t.Fatalf("the writer reads a.txt as %q", content)
	}
	if body := writer.MustGit(dir, "log", "-1", "--format=%B"); !strings.HasPrefix(body, "Merge branch 'main' of "+gitWorldUrl(world)+"\n\n# Conflicts:\n#\ta.txt\n") {
		t.Fatalf("the second merge's message is %q", body)
	}
	if _, err := os.Stat(filepath.Join(porcelain.dir, ".git", "MERGE_HEAD")); err == nil {
		t.Fatal("MERGE_HEAD stands after the merge's commit")
	}
	// up to date: a pull with nothing new merges nothing
	if again := porcelain.run("pull"); !strings.Contains(again.Stdout, "Already up to date.") {
		t.Fatalf("a pull with nothing new said %q", again.Stdout)
	}
}

// A branch that is named goes to its own name, as git pushes it: without an upstream, and beside one of another name.
func TestPushNamesItsBranch(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"a.txt": evsgit.Text("a\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the writer's push: %s", out)
	}
	porcelain := gitWorldPorcelain(t, bundled)
	porcelain.run("clone", gitWorldUrl(world))
	for _, step := range []struct {
		branch string
		// a push before, which sets what the branch tracks
		tracks []string
	}{{branch: "side"}, {branch: "topic", tracks: []string{"push", "-u", "origin", "topic:main"}}} {
		porcelain.run("switch", "-c", step.branch)
		for at, args := range [][]string{step.tracks, {"push", "origin", step.branch}} {
			if args == nil {
				continue
			}
			porcelain.write(step.branch+".txt", strings.Repeat("a line\n", at+1))
			porcelain.run("add", "-A")
			porcelain.run("commit", "-m", step.branch)
			pushed := porcelain.run(args...)
			if named := " * [new branch]      " + step.branch + " -> " + step.branch; at == 1 && !strings.Contains(pushed.Stderr, named) {
				t.Errorf("the push of %s said %q", step.branch, pushed.Stderr)
			}
		}
	}
	// HEAD is the branch that is checked out, under its own name or the one after the colon
	porcelain.run("switch", "-c", "last")
	for _, step := range []struct{ source, named string }{{source: "HEAD", named: "last -> last"}, {source: "HEAD:other", named: "last -> other"}} {
		if pushed := porcelain.run("push", "origin", step.source); !strings.Contains(pushed.Stderr, " * [new branch]      "+step.named) {
			t.Errorf("the push of %s said %q", step.source, pushed.Stderr)
		}
	}
}

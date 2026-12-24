//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// JJ-2 (DESIGN-COMPUTE §52.2's taint rows, §13.6; I-9, R-JJ-3): worktrees of one repo share the device's store of its
// objects, and an object standing there says nothing of its provenance. Whatever one run fetched, another run is
// tainted by its own fetch before a byte of it reaches its worktree, and by naming one of its oids before the answer.

package sidecar_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A run's worktree on device's store: the porcelain and what its taints saw.
type gitStoreRun struct {
	*gitPorcelain
	*gitTaintRecorder
	// The worktree's directory.
	dir string
	// What the run's taint answers, a refusal to persist it among them.
	taintErr error
	// Called at each taint, before it answers.
	atTaint func()
}

// The run's taint: recorded, then answered.
func (self *gitStoreRun) taintRun(ctx context.Context) error {
	if self.atTaint != nil {
		self.atTaint()
	}
	if err := self.gitTaintRecorder.taint(ctx); err != nil {
		return err
	}
	return self.taintErr
}

// A run in a fresh directory of its own, borrowing device's store as ur git in a workspace does.
func newGitStoreRun(t *testing.T, device *evsgit.Device) *gitStoreRun {
	t.Helper()
	dir, fileSystem := gitWorldWorktree(t)
	settings := sidecar.DefaultGitSettings()
	settings.Clock = sidecartest.NewFakeClock(time.Unix(1767225600, 0))
	run := &gitStoreRun{
		gitPorcelain: &gitPorcelain{
			t: t, dir: dir, fileSystem: fileSystem, settings: settings,
			committer: &sidecar.GitCommitter{ClientId: device.ClientId, Name: device.Label},
		},
		gitTaintRecorder: &gitTaintRecorder{dir: dir},
		dir:              dir,
	}
	run.connect = func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
		return &sidecar.GitEvsArgs{Evs: device.Client, Directory: dir, Temporary: true, Taint: run.taintRun}, nil
	}
	return run
}

// A repo whose main holds a base of the writer's and, on top, another member's commit, which one run on the bundled
// device has fetched into the device's store. Answers a function that makes a run whose worktree stands at the base,
// and the other member's commit, tree and blob.
func gitStoreWithOutsider(t *testing.T) (*evsgit.World, *evsgit.Device, func() *gitStoreRun, []string) {
	t.Helper()
	world, writer, bundled := newGitWorld(t)
	other := world.Device("other-member", &evsgit.DeviceSettings{OtherMember: true})
	dir := writer.Clone()
	writer.Commit(dir, "base", map[string]*string{"README": evsgit.Text("base\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the base: %s", out)
	}
	// every worktree at the base is cloned before the push, so none of them has judged it
	waiting := []*gitStoreRun{}
	for range 12 {
		run := newGitStoreRun(t, bundled)
		run.run("clone", gitWorldUrl(world))
		if run.calls != 0 {
			t.Fatal("a member's own untainted push tainted the run")
		}
		waiting = append(waiting, run)
	}
	if err := other.Replay("main"); err != nil {
		t.Fatal(err)
	}
	otherDir := other.Clone()
	other.Commit(otherDir, "outside", map[string]*string{"from-other.txt": evsgit.Text("from another member\n")})
	if out, ok := other.Push(otherDir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the other member's push: %s", out)
	}
	oids := []string{}
	for _, name := range []string{"HEAD", "HEAD^{tree}", "HEAD:from-other.txt"} {
		oids = append(oids, strings.TrimSpace(other.MustGit(otherDir, "rev-parse", name)))
	}
	first := newGitStoreRun(t, bundled)
	first.run("clone", gitWorldUrl(world))
	if first.calls == 0 || len(first.heldAtTaint) != 0 {
		t.Fatalf("the first run's clone: %d taints, its worktree held %v", first.calls, first.heldAtTaint)
	}
	return world, bundled, func() *gitStoreRun {
		t.Helper()
		if len(waiting) == 0 {
			t.Fatal("no worktree at the base is left")
		}
		run := waiting[0]
		waiting = waiting[1:]
		return run
	}, oids
}

// A push one run fetched taints every other run that fetches it, though the store holds its objects already: before
// the worktree's refs, its replay state or its first byte; and a run whose taint does not persist gets none of them.
func TestStoreHeldPushTaintsEachFetch(t *testing.T) {
	world, bundled, atBase, oids := gitStoreWithOutsider(t)
	gitStock(t, bundled.Mount.BareDir, "cat-file", "-e", oids[0])

	for _, command := range []string{"fetch", "pull"} {
		run := atBase()
		before := strings.TrimSpace(gitStock(t, run.dir, "rev-parse", "refs/remotes/origin/main"))
		tracked, objectsAtTaint := "", ""
		run.atTaint = func() {
			if tracked == "" {
				tracked = strings.TrimSpace(gitStock(t, run.dir, "rev-parse", "refs/remotes/origin/main"))
				objectsAtTaint = gitStock(t, run.dir, "count-objects")
			}
		}
		run.run(command)
		if run.calls == 0 {
			t.Fatalf("%s of a push the store holds tainted nothing", command)
		}
		if tracked != before {
			t.Fatalf("%s moved origin/main to %s before the taint", command, tracked)
		}
		if !strings.HasPrefix(objectsAtTaint, "0 objects") {
			t.Fatalf("%s wrote objects into the worktree before the taint: %s", command, objectsAtTaint)
		}
		for _, held := range run.heldAtTaint {
			if held == "from-other.txt" {
				t.Fatalf("%s wrote the push's file before the taint", command)
			}
		}
		if after := strings.TrimSpace(gitStock(t, run.dir, "rev-parse", "refs/remotes/origin/main")); after != oids[0] {
			t.Fatalf("%s left origin/main at %s", command, after)
		}
	}

	fresh := newGitStoreRun(t, bundled)
	fresh.run("clone", gitWorldUrl(world))
	if fresh.calls == 0 || len(fresh.heldAtTaint) != 0 {
		t.Fatalf("a clone of a push the store holds: %d taints, its worktree held %v", fresh.calls, fresh.heldAtTaint)
	}

	refused := atBase()
	refused.taintErr = errors.New("the taint did not persist")
	if result := refused.try("pull"); result.ExitCode == 0 {
		t.Fatal("a pull whose taint did not persist answered success")
	}
	if _, err := os.Stat(filepath.Join(refused.dir, "from-other.txt")); !os.IsNotExist(err) {
		t.Fatalf("a pull whose taint did not persist wrote the push's file: %v", err)
	}
	if tracked := strings.TrimSpace(gitStock(t, refused.dir, "rev-parse", "refs/remotes/origin/main")); tracked == oids[0] {
		t.Fatal("a pull whose taint did not persist moved origin/main")
	}
}

// A run that never fetched the push and names one of its oids is tainted before the answer, by whatever command, in
// full or short; where its taint does not persist nothing of the object is answered; its own history taints nothing.
func TestStoreObjectNamedByOidTaintsFirst(t *testing.T) {
	_, _, atBase, oids := gitStoreWithOutsider(t)
	commit, blob := oids[0], oids[2]

	own := atBase()
	head := strings.TrimSpace(own.run("log", "-n", "1", "--format=%H").Stdout)
	for _, args := range [][]string{{"log"}, {"show", head}, {"show", head[:10]}, {"show", head + ":README"}, {"diff"}, {"status"}} {
		own.run(args...)
	}
	if own.calls != 0 {
		t.Fatal("the worktree's own history tainted the run")
	}
	for _, unknown := range []string{strings.Repeat("0", 39) + "1", "0000001"} {
		if result := own.try("show", unknown); result.ExitCode == 0 || own.calls != 0 {
			t.Fatalf("show of an oid nothing holds: exit %d, %d taints", result.ExitCode, own.calls)
		}
	}

	refused := atBase()
	refused.taintErr = errors.New("the taint did not persist")
	for _, args := range [][]string{
		{"show", commit}, {"show", commit[:12]}, {"show", commit + ":from-other.txt"}, {"show", commit + "^"}, {"log", commit}, {"log", "HEAD.." + commit},
		{"diff", commit}, {"diff", "HEAD", commit}, {"branch", "taken", commit}, {"tag", "taken", commit}, {"switch", "-c", "taken", commit},
		{"reset", "--hard", commit}, {"merge", commit}, {"show", blob}, {"tag", "taken", blob},
	} {
		calls := refused.calls
		result := refused.try(args...)
		if result.ExitCode == 0 || strings.Contains(result.Stdout+result.Stderr, "another member") || strings.Contains(result.Stdout, "outside") {
			t.Fatalf("%q with a taint that does not persist answered %d: %s%s", args, result.ExitCode, result.Stdout, result.Stderr)
		}
		if refused.calls == calls && !strings.Contains(result.Stderr, "unknown revision") {
			t.Fatalf("%q was refused with no taint asked: %s", args, result.Stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(refused.dir, "from-other.txt")); !os.IsNotExist(err) {
		t.Fatalf("the refused commands wrote the push's file: %v", err)
	}
	if refs := gitStock(t, refused.dir, "for-each-ref", "--format=%(refname) %(objectname)"); strings.Contains(refs, "taken") || strings.Contains(refs, commit) {
		t.Fatalf("the refused commands left refs:\n%s", refs)
	}

	for _, args := range [][]string{
		{"show", commit}, {"show", commit[:12]}, {"log", "-n", "1", commit}, {"diff", "HEAD", commit}, {"branch", "taken", commit},
		{"switch", "-c", "taken", commit}, {"merge", commit},
	} {
		run := atBase()
		run.run(args...)
		if run.calls == 0 {
			t.Fatalf("%q of an oid only the store holds tainted nothing", args)
		}
		for _, held := range run.heldAtTaint {
			if held == "from-other.txt" {
				t.Fatalf("%q wrote the push's file before the taint", args)
			}
		}
	}
}

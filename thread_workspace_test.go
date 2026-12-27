//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The bundled git saves work to an isolated EVS world. Only the run's dedicated branch moves.
package sidecar_test

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A save goes on where an earlier one stopped once it had made the branch, and a second one sees the same tip and the same
// thread, one the person finished too. A branch of that name at another commit is what the run saved before: the save goes
// on from it, and both stay in its history. Another device can recover the uncommitted edit.
func TestThreadWorkspacePreservedOnTheRunsOwnBranch(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	writer.Commit(dir, "first", map[string]*string{"README.md": evsgit.Text("original\n")})
	if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("the fixture push: %s", out)
	}
	repo, _, work, _ := gitWorldClone(t, world, bundled, "main", "")
	if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("saved edit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vault := newTestRecordWorld(t)
	store := testThreadStore(t, vault.device(true).open())
	runId, agentId := sidecar.NewId(), sidecar.NewId()
	branch := "ur/" + hex.EncodeToString(runId[:]) + "/open"
	if _, owned := sidecar.EvsOwnedRefOwner([]byte(branch)); owned {
		t.Fatal("a run id was treated as a sidecar-owned ref")
	}
	args := &sidecar.ThreadWorkspaceArgs{Store: store, Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceRun, RunId: &runId, AgentId: &agentId},
		Committer: &sidecar.GitCommitter{ClientId: bundled.ClientId, Name: "bundled"}}
	gitStock(t, work, "branch", branch)
	filed, err := repo.PreserveThreadWorkspace(t.Context(), args)
	if err != nil || !filed.Opened || filed.Version.Thread.What != sidecar.ThreadWhatWorkspace || filed.Version.Thread.Where.Branch != branch {
		t.Fatalf("filing: %+v %v", filed, err)
	}
	again, err := repo.PreserveThreadWorkspace(t.Context(), args)
	if err != nil || again.Opened || again.Version.Thread.Id != filed.Version.Thread.Id || *again.Version.Thread.Where.Oid != *filed.Version.Thread.Where.Oid {
		t.Fatalf("retry: %+v %v", again, err)
	}
	if _, err := store.Close(t.Context(), filed.Version.Thread.Id, sidecar.ThreadStateFinished, &sidecar.ThreadClose{
		By: sidecar.ThreadCloserPerson, AtMillis: store.Now().UnixMilli(), Evidence: sidecar.ThreadEvidenceFinished,
	}, sidecar.RecordSourceApprover); err != nil {
		t.Fatal(err)
	}
	if again, err = repo.PreserveThreadWorkspace(t.Context(), args); err != nil || again.Opened || again.Version.Thread.Id != filed.Version.Thread.Id {
		t.Fatalf("a save after the person finished its thread: %+v %v", again, err)
	}
	otherRunId := sidecar.NewId()
	gitStock(t, work, "branch", "ur/"+hex.EncodeToString(otherRunId[:])+"/open", "main")
	other := *args
	other.Source.RunId = &otherRunId
	before := strings.TrimSpace(gitStock(t, work, "rev-parse", "main"))
	joined, err := repo.PreserveThreadWorkspace(t.Context(), &other)
	if err != nil || !joined.Opened || joined.Version.Thread.Where.Branch != "ur/"+hex.EncodeToString(otherRunId[:])+"/open" {
		t.Fatalf("a branch of the run's name at another commit: %+v %v", joined, err)
	}
	if history := gitStock(t, work, "log", "--format=%H", joined.Version.Thread.Where.Branch); !strings.Contains(history, before) ||
		!strings.Contains(history, filed.Version.Thread.Where.Oid.String()) {
		t.Fatalf("a commit of the run's branch is gone from its history: %s", history)
	}
	for name, want := range map[string]string{"main": "original\n", branch: "saved edit\n"} {
		_, _, clone, _ := gitWorldClone(t, world, bundled, name, "")
		content, err := os.ReadFile(filepath.Join(clone, "README.md"))
		if err != nil || string(content) != want {
			t.Fatalf("branch %q: %q, %v", name, content, err)
		}
	}
}

// A run taken up again after its work was saved goes on from the branch it was on before, or in a new clone where its
// folder is gone. What it leaves then is saved too, on the same branch after what was saved first, and is the same thread.
func TestThreadWorkspacePreservedAgainOnceItsRunWentOn(t *testing.T) {
	for _, cloned := range []bool{false, true} {
		world, writer, bundled := newGitWorld(t)
		dir := writer.Clone()
		writer.Commit(dir, "first", map[string]*string{"README.md": evsgit.Text("original\n")})
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the fixture push: %s", out)
		}
		store := testThreadStore(t, newTestRecordWorld(t).device(true).open())
		runId, agentId := sidecar.NewId(), sidecar.NewId()
		args := &sidecar.ThreadWorkspaceArgs{Store: store, Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceRun, RunId: &runId, AgentId: &agentId},
			Committer: &sidecar.GitCommitter{ClientId: bundled.ClientId, Name: "bundled"}}
		repo, _, work, _ := gitWorldClone(t, world, bundled, "main", "")
		if err := os.WriteFile(filepath.Join(work, "README.md"), []byte("saved edit\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		first, err := repo.PreserveThreadWorkspace(t.Context(), args)
		if err != nil {
			t.Fatalf("cloned %v: the first save: %v", cloned, err)
		}
		if cloned {
			repo, _, work, _ = gitWorldClone(t, world, bundled, "main", "")
		} else if _, err := repo.Switch(t.Context(), "main", false, ""); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, "later.txt"), []byte("after the restart\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		again, err := repo.PreserveThreadWorkspace(t.Context(), args)
		if err != nil {
			t.Fatalf("cloned %v: the second save: %v", cloned, err)
		}
		saved, tip := first.Version.Thread.Where, again.Version.Thread.Where
		if again.Opened || again.Version.Thread.Id != first.Version.Thread.Id || tip.Branch != saved.Branch || *tip.Oid == *saved.Oid {
			t.Fatalf("cloned %v: the second save filed %+v after %+v", cloned, tip, saved)
		}
		_, _, clone, _ := gitWorldClone(t, world, bundled, tip.Branch, "")
		for name, want := range map[string]string{"README.md": "original\n", "later.txt": "after the restart\n"} {
			if content, err := os.ReadFile(filepath.Join(clone, name)); err != nil || string(content) != want {
				t.Fatalf("cloned %v: %s on the run's branch: %q, %v", cloned, name, content, err)
			}
		}
		if history := gitStock(t, clone, "log", "--format=%H"); !strings.Contains(history, saved.Oid.String()) {
			t.Fatalf("cloned %v: what was saved first is not in the branch's history: %s", cloned, history)
		}
	}
}

// Another device's push reaches the check without moving any local reference or writing the new objects.
// The same repository with the read refused gets an unverified finding, never stale proof of a merge.
func TestThreadScanReadsFreshEvsHeadsWithoutFetching(t *testing.T) {
	world, writer, bundled := newGitWorld(t)
	dir := writer.Clone()
	push := func() {
		t.Helper()
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("the fixture push: %s", out)
		}
	}
	writer.Commit(dir, "first", map[string]*string{"README.md": evsgit.Text("original\n")})
	push()
	repo, _, work, _ := gitWorldClone(t, world, bundled, "main", "")
	before, err := repo.Refs().Read(sidecar.GitRemotePrefix + "main")
	if err != nil || before == nil {
		t.Fatalf("before: %v %v", before, err)
	}
	commit := writer.Commit(dir, "second", map[string]*string{"README.md": evsgit.Text("changed remotely\n")})
	push()
	raw, err := hex.DecodeString(commit)
	if err != nil {
		t.Fatal(err)
	}
	tip := sidecar.EvsGitOid(raw)
	calls := 0
	args := &sidecar.ThreadScanArgs{Path: work, Tips: []sidecar.EvsGitOid{tip}, Evs: func(ctx context.Context, remote *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
		calls++
		if remote.RepoId != world.RepoId() {
			t.Fatalf("unexpected remote: %v", remote)
		}
		return &sidecar.GitEvsArgs{Evs: bundled.Client, Taint: func(context.Context) error { return nil }}, nil
	}}
	scan, err := sidecar.ThreadScanRepository(t.Context(), args)
	if err != nil || scan.Unverified != nil || !scan.Tips[tip].InDefault || !scan.Tips[tip].Referenced || calls != 1 {
		t.Fatalf("fresh read: %+v %v calls=%d", scan, err, calls)
	}
	after, err := repo.Refs().Read(sidecar.GitRemotePrefix + "main")
	if err != nil || after == nil || *after != *before || repo.Objects().HasGitObject(tip) {
		t.Fatalf("modified the worktree: %v %v", after, err)
	}
	args.Evs = func(context.Context, *sidecar.GitRemoteUrl) (*sidecar.GitEvsArgs, error) {
		return nil, sidecar.ErrGitNotConnected
	}
	refused, err := sidecar.ThreadScanRepository(t.Context(), args)
	if err != nil || !errors.Is(refused.Unverified, sidecar.ErrGitNotConnected) || len(refused.Findings) != 1 || !refused.Findings[0].Unverified {
		t.Fatalf("refused: %+v %v", refused, err)
	}
}

// Finish consumes the authenticated branch, checks actual bytes and moves only the reviewed default.
// The receiver sees both signed parents and fresh objects. A moved base or a failed parse refuses the write.
func TestThreadFinishEvsRun(t *testing.T) {
	checkThreadFinishEvsRun(t, "publish")
}

// A moved target invalidates the approved branch update.
func TestThreadFinishEvsRunMovedBranch(t *testing.T) {
	checkThreadFinishEvsRun(t, "changed")
}

// Failed checks must leave the published branch untouched.
func TestThreadFinishEvsRunFailedCheck(t *testing.T) {
	checkThreadFinishEvsRun(t, "failed")
}

// Exercise the publication boundary for a member without admin rights.
func TestThreadFinishEvsRunOrdinaryMember(t *testing.T) {
	checkThreadFinishEvsRun(t, "ordinary")
}

// Verify the published objects and signed parents against the reviewed branch.
func checkThreadFinishEvsRun(t *testing.T, mode string) {
	t.Helper()
	ctx := t.Context()
	world, writer, bundled := newGitWorld(t)
	if mode == "publish" {
		bundled = world.Device("holder", &evsgit.DeviceSettings{Admin: true})
	}

	dir := writer.Clone()
	push := func() {
		if out, ok := writer.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatal(out)
		}
	}
	writer.Commit(dir, "first", map[string]*string{"README.md": evsgit.Text("original\n")})
	push()
	repo, _, work, _ := gitWorldClone(t, world, bundled, "main", "")
	data := "{\"saved\":true}\n"
	if mode == "failed" {
		data = "{"
	}
	if err := os.WriteFile(filepath.Join(work, "result.json"), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	vault := newTestRecordWorld(t)
	store := testThreadStore(t, vault.device(true).open())
	run, agent := sidecar.NewId(), sidecar.NewId()
	vault.runs.StartRun(run)
	args := &sidecar.ThreadWorkspaceArgs{Store: store, Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceRun, RunId: &run, AgentId: &agent},
		Committer: &sidecar.GitCommitter{ClientId: bundled.ClientId, Name: "bundled"}}
	filed, err := repo.PreserveThreadWorkspace(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	v := filed.Version
	trust := false
	access := &sidecar.GitEvsArgs{Evs: bundled.Client, Trust: func(_ context.Context, signer sidecar.Id, _ *sidecar.EvsPushProvenance) bool {
		return trust && (signer == writer.SidecarId || signer == bundled.SidecarId)
	}}
	runner := sidecar.MemberThreadFinishForTest(access, bundled.ClientId, v)
	if _, err := runner.Inspect(ctx, v, sidecar.ThreadFinishMerge); err == nil {
		t.Fatal("untrusted provenance passed review")
	}
	trust = true
	if mode == "publish" {
		if err := sidecar.MemberThreadDropForTest(ctx, access, bundled.ClientId, v.Thread); err != nil {
			t.Fatalf("run branch Drop and Restore: %v", err)
		}
	}
	name := v.Thread.Where.Branch
	v.Thread.Where.Branch = "main"
	if _, err := runner.Inspect(ctx, v, sidecar.ThreadFinishMerge); err == nil {
		t.Fatal("substituted branch")
	}
	v.Thread.Where.Branch = name
	step, err := runner.Inspect(ctx, v, sidecar.ThreadFinishMerge)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Prepare(ctx, *step, nil); err != nil {
		t.Fatal(err)
	}
	failed, err := runner.Check(ctx, *step)
	if err != nil || (failed == 0) != (mode != "failed") {
		t.Fatalf("check %d %v", failed, err)
	}
	if mode == "changed" {
		writer.Commit(dir, "moved", map[string]*string{"other.md": evsgit.Text("other\n")})
		push()
	}
	evidence, err := runner.Publish(ctx, *step, nil)
	if mode == "failed" || mode == "changed" {
		if err == nil || evidence != nil {
			t.Fatalf("unsafe publish %v %v", evidence, err)
		}
		_, _, received, _ := gitWorldClone(t, world, bundled, "main", "")
		if _, err := os.Lstat(filepath.Join(received, "result.json")); !os.IsNotExist(err) {
			t.Fatalf("unexpected file %v", err)
		}
		return
	}
	if err != nil || evidence == nil || !evidence.Merged || evidence.Commit == nil {
		t.Fatalf("publish %v %v", evidence, err)
	}
	receiving, _, clone, _ := gitWorldClone(t, world, bundled, "main", "")
	commit, err := receiving.Objects().ReadCommit(ctx, *evidence.Commit)
	if err != nil || len(commit.ParentOids) != 2 || commit.ParentOids[0].String() != step.Base || commit.ParentOids[1].String() != step.Tip {
		t.Fatalf("parents %v %v", commit, err)
	}
	got, err := os.ReadFile(filepath.Join(clone, "result.json"))
	if err != nil || string(got) != data {
		t.Fatalf("content %q %v", got, err)
	}
	if _, err := runner.Publish(ctx, *step, nil); err == nil {
		t.Fatal("published twice")
	}
}

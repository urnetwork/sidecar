//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The bundled git saves work to an isolated EVS world. Only the run's dedicated branch moves.
package sidecar_test

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A second save sees the same tip and the same thread. Another device can recover the uncommitted edit.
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
	filed, err := repo.PreserveThreadWorkspace(t.Context(), args)
	if err != nil || !filed.Opened || filed.Version.Thread.What != sidecar.ThreadWhatWorkspace || filed.Version.Thread.Where.Branch != branch {
		t.Fatalf("filing: %+v %v", filed, err)
	}
	again, err := repo.PreserveThreadWorkspace(t.Context(), args)
	if err != nil || again.Opened || again.Version.Thread.Id != filed.Version.Thread.Id || *again.Version.Thread.Where.Oid != *filed.Version.Thread.Where.Oid {
		t.Fatalf("retry: %+v %v", again, err)
	}
	for name, want := range map[string]string{"main": "original\n", branch: "saved edit\n"} {
		_, _, clone, _ := gitWorldClone(t, world, bundled, name, "")
		content, err := os.ReadFile(filepath.Join(clone, "README.md"))
		if err != nil || string(content) != want {
			t.Fatalf("branch %q: %q, %v", name, content, err)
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

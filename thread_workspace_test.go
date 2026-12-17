//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// The bundled git saves work to an isolated EVS world. Only the run's dedicated branch moves.
package sidecar_test

import (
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
	branch := "ur/" + runId.String() + "/open"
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

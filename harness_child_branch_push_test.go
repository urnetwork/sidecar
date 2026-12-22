//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// A writer's push from its copy of its lead's clone, over the real store (section 34.8's own and back rows).

package sidecar_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/evsgit"
)

// A writer's branch carries the lead's unpushed commit and its own, over the main its lead fetched: neither the
// commits another client pushed nor a blob the lead's sparse clone left out.
func TestHarnessWriterCopyPushesOverFetched(t *testing.T) {
	checkHarnessWriterCopyPush(t, "a whole clone", "", false)
	checkHarnessWriterCopyPush(t, "a sparse clone", "docs", false)
	checkHarnessWriterCopyPush(t, "a sparse clone behind the main it fetched", "docs", true)
}

// One lead's clone, sparse under sparse unless it is "", its copy and the push from it. With moved, main moves on
// after the lead's clone, and the lead fetches it without a merge.
func checkHarnessWriterCopyPush(t *testing.T, name string, sparse string, moved bool) {
	t.Helper()
	world, other, bundled := newGitWorld(t)
	dir := other.Clone()
	film := "a film no writer of the pages needs\n"
	other.Commit(dir, "first", map[string]*string{"docs/plan.md": evsgit.Text("plan\n"), "assets/film.bin": evsgit.Text(film)})
	if out, ok := other.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
		t.Fatalf("%s: the first push: %s", name, out)
	}
	evs := &sidecar.GitEvsArgs{Evs: bundled.Client, Taint: (&gitTaintRecorder{dir: t.TempDir()}).taint}
	var unpushed sidecar.EvsGitOid
	files, branch := sidecar.HarnessWriterCopyForTest(t, func(files sidecar.GitFileSystem) {
		lead, _, err := sidecar.GitClone(t.Context(), &sidecar.GitCloneArgs{Url: gitWorldUrl(world), FileSystem: files, Sparse: sparse, Evs: evs})
		if err != nil {
			t.Fatalf("%s: the lead's clone: %v", name, err)
		}
		unpushed = gitTestCommit(t, lead, "main", "the lead's commit", "bundled", bundled.Email(), map[string]*string{"docs/plan.md": evsgit.Text("plan, begun\n")})
		if !moved {
			return
		}
		other.Commit(dir, "second", map[string]*string{"README.md": evsgit.Text("# readme\n")})
		if out, ok := other.Push(dir, "origin", "HEAD:refs/heads/main"); !ok {
			t.Fatalf("%s: the second push: %s", name, out)
		}
		if _, err := lead.Fetch(t.Context(), []string{"main"}); err != nil {
			t.Fatalf("%s: the lead's fetch: %v", name, err)
		}
	})
	writer, err := sidecar.OpenGitRepository(t.Context(), &sidecar.GitOpenArgs{FileSystem: files})
	if err != nil {
		t.Fatal(err)
	}
	if err := writer.Connect(evs); err != nil {
		t.Fatal(err)
	}
	own := gitTestCommit(t, writer, branch, "the writer's commit", "bundled", bundled.Email(), map[string]*string{"docs/about.md": evsgit.Text("about\n")})
	pushed, err := writer.Push(t.Context(), &sidecar.GitPushArgs{SetUpstream: true})
	if err != nil {
		t.Fatalf("%s: the writer's push: %v", name, err)
	}
	if !pushed.Created || len(pushed.Commits) != 2 || !slices.Contains(pushed.Commits, unpushed) || !slices.Contains(pushed.Commits, own) {
		t.Fatalf("%s: the push carried %v, want the lead's %s and the writer's %s", name, pushed.Commits, unpushed, own)
	}
	if oid := gitWorldBlobOid(t, other, dir, film); sparse != "" && !writer.Objects().Promised(oid) {
		t.Fatalf("%s: the push fetched a blob its sparse clone left out", name)
	}
	// the kept state still lets the writer fetch the branch it starts from
	if _, err := writer.Fetch(t.Context(), []string{"main"}); err != nil {
		t.Fatalf("%s: the writer's fetch of main: %v", name, err)
	}
	main := strings.TrimSpace(other.MustGit(dir, "rev-parse", "HEAD"))
	if tracked, err := writer.Refs().Read(sidecar.GitRemotePrefix + "main"); err != nil || tracked == nil || tracked.String() != main {
		t.Fatalf("%s: the writer's origin/main reads %v, want %s: %v", name, tracked, main, err)
	}
	reader := world.Device("reader", nil)
	if err := reader.Replay(branch); err != nil {
		t.Fatalf("%s: a reader's replay of the writer's branch: %v", name, err)
	}
	readerDir := reader.Clone()
	reader.MustGit(readerDir, "fetch", "-q", "origin")
	if got := strings.TrimSpace(reader.MustGit(readerDir, "rev-parse", "origin/"+branch)); got != own.String() {
		t.Fatalf("%s: stock git reads the writer's branch at %s, want %s", name, got, own)
	}
}

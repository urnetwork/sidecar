package sidecar

import (
	"context"
	"errors"
	"slices"
	"testing"
)

// A run's repositories: the person's choice, what it takes over, what it opens, and what a session has opened in all.
func TestRunGitHosts(t *testing.T) {
	ctx := context.Background()
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	ids := []Id{}
	for range 5 {
		id := NewId()
		if err := runs.Create(ctx, &RunFile{RunId: id, Harness: "test"}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	top, child, sibling, grandchild, continued := ids[0], ids[1], ids[2], ids[3], ids[4]
	start := func(runId Id, start *RunGitHostStart) {
		t.Helper()
		if err := runs.StartGitHosts(ctx, runId, start); err != nil {
			t.Fatal(err)
		}
	}
	check := func(runId Id, held []RunGitHostRepository, opened ...string) {
		t.Helper()
		repositories, all, err := runs.GitHosts(runId)
		if err != nil || !slices.Equal(repositories, held) || !slices.Equal(all, opened) {
			t.Errorf("%+v and %q, %v", repositories, all, err)
		}
	}
	start(top, &RunGitHostStart{Chosen: []string{"code.example/acme/app", "code.example/acme/app"}})
	check(top, []RunGitHostRepository{{Name: "code.example/acme/app"}})
	start(child, &RunGitHostStart{ParentRunId: top})
	start(sibling, &RunGitHostStart{ParentRunId: top})
	start(grandchild, &RunGitHostStart{ParentRunId: child})
	for range 2 {
		if err := runs.OpenGitHost(ctx, grandchild, "code.example/acme/site"); err != nil {
			t.Fatal(err)
		}
	}
	if err := runs.OpenGitHost(ctx, sibling, "code.example/acme/app"); err != nil {
		t.Fatal(err)
	}
	// what a run opens is noted above it, and never beside it, though a push names it there too
	check(grandchild, []RunGitHostRepository{{Name: "code.example/acme/app", Opened: false}, {Name: "code.example/acme/site", Opened: true}}, "code.example/acme/site", "code.example/acme/app")
	check(child, []RunGitHostRepository{{Name: "code.example/acme/app", Opened: false}, {Name: "code.example/acme/site", Opened: true}}, "code.example/acme/site", "code.example/acme/app")
	check(sibling, []RunGitHostRepository{{Name: "code.example/acme/app", Opened: true}}, "code.example/acme/app", "code.example/acme/site")
	check(top, []RunGitHostRepository{{Name: "code.example/acme/app", Opened: true}, {Name: "code.example/acme/site", Opened: true}}, "code.example/acme/app", "code.example/acme/site")
	// the session goes on in a run of its own, on what it had
	start(continued, &RunGitHostStart{FromRunId: top})
	check(continued, []RunGitHostRepository{{Name: "code.example/acme/app", Opened: true}, {Name: "code.example/acme/site", Opened: true}}, "code.example/acme/app", "code.example/acme/site")
	// a run nobody made has none, and takes none
	if _, _, err := runs.GitHosts(NewId()); err == nil {
		t.Error("a run with no file answers")
	}
	if err := runs.OpenGitHost(ctx, NewId(), "code.example/acme/app"); err == nil {
		t.Error("a run with no file opened a repository")
	}
	if err := runs.StartGitHosts(ctx, NewId(), &RunGitHostStart{Chosen: []string{"code.example/acme/app"}}); !errors.Is(err, ErrRunUnknown) {
		t.Error(err)
	}
}

//go:build !ios_extension && !sidecar_http && !js && !windows

package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A session's commits for a git host wait for the person: only they push them, seeing the same card an agent's push has,
// and only what the card showed is sent. Where the host's branch moved on, nothing of it is replaced: the commits go
// beside it under a name of their own. The folder goes after it.
func TestHarnessKeptPushedByThePerson(t *testing.T) {
	kept := newTestHarnessKept(t, newTestHarnessStarts(t))
	host := newTestGitHostWorld(t, "acme/app.git")
	person := &testGitHostPerson{t: t, world: host, root: t.TempDir(), says: func(SidecarActionKind, string) bool { return false }}
	source, onHost := newTestGitHostSource(t), filepath.Join(host.server.root, "acme/app.git")
	source.write("README.md", "Read me first.\n")
	source.commit("First")
	gitStock(t, onHost, "fetch", "-q", source.dir, "main:main")
	registered, _, _ := kept.world.harness.tools.Tool(HarnessToolGit, HarnessProfileLocal)
	registered.(*GitTool).hosts, registered.(*GitTool).personOf = person, testGitPerson
	events := kept.prompt("Add a note to the repository.",
		testHarnessGitCall(t, "clone", "clone", "git@code.example:acme/app.git", "work"),
		[3]string{"write", "write", `{"path":"work/note.txt","content":"Kept.\n"}`},
		testHarnessGitCall(t, "add", "-C", "work", "add", "-A"),
		testHarnessGitCall(t, "commit", "-C", "work", "commit", "-m", "Add the note"))
	kept.answered(events, "commit", "Add the note")
	folder, harness, ctx := kept.close(func(ctx context.Context) error { return nil }), kept.world.harness, t.Context()
	kept.await(nil)
	if row := *kept.kept().Repositories[0]; row != (HarnessKeptRepository{Directory: "work", Remote: "code.example/acme/app", Host: "code.example", CommitCount: 1, Way: HarnessKeptPushes}) {
		t.Errorf("%+v", row)
	}
	kept.await(nil)

	prepare := func() *HarnessKeptPush {
		t.Helper()
		push, err := harness.PrepareKeptPush(ctx, folder, "work", SidecarActConfirmed)
		if err != nil || push.Digest == "" || push.Page == nil || push.Removed {
			t.Fatalf("%+v, %v", push, err)
		}
		return push
	}
	value := func(page *ApprovalPage, id string) string {
		at := slices.IndexFunc(page.Lines, func(line *ApprovalLine) bool { return line.Id == id })
		if at < 0 || len(page.Lines[at].Values) != 1 {
			t.Fatalf("no line %s in %+v", id, page.Lines)
		}
		return page.Lines[at].Values[0].Text
	}
	shown := prepare()
	if repository, branch := value(shown.Page, "repository"), value(shown.Page, "branch"); repository != "code.example/acme/app" || branch != "main" {
		t.Errorf("the card names %q and %q", repository, branch)
	}
	source.write("README.md", "Moved on.\n")
	source.commit("Moved")
	gitStock(t, onHost, "fetch", "-q", source.dir, "main:main")
	for what, digest := range map[string]string{"to a branch that moved since it was shown": shown.Digest, "nobody was shown": ""} {
		if _, err := harness.SendKeptPush(ctx, folder, "work", digest, SidecarActConfirmed); !errors.Is(err, ErrHarnessKeptChanged) {
			t.Errorf("a push %s: %v", what, err)
		}
	}
	access := host.authority.access.Repositories
	host.authority.access.Repositories = nil
	if _, err := harness.PrepareKeptPush(ctx, folder, "work", SidecarActConfirmed); !errors.Is(err, ErrHarnessKeptNotListed) {
		t.Errorf("a repository that isn't on the list: %v", err)
	}
	host.authority.access.Repositories = access
	if refs := gitStock(t, onHost, "for-each-ref", "--format=%(refname)"); refs != "refs/heads/main\n" {
		t.Errorf("the host has %q before the person said yes", refs)
	}
	kept.starts.holds(folder, "Add the note")

	again := prepare()
	aside := value(again.Page, "branch")
	if !strings.HasPrefix(aside, "main-") {
		t.Errorf("the commits go to %q", aside)
	}
	if sent, err := harness.SendKeptPush(ctx, folder, "work", again.Digest, SidecarActConfirmed); err != nil || !sent.Removed {
		t.Fatalf("%+v, %v", sent, err)
	}
	kept.gone(folder)
	for branch, want := range map[string]string{"main": "Moved\nFirst\n", aside: "Add the note\nFirst\n"} {
		if subjects := gitStock(t, onHost, "log", "--format=%s", branch); subjects != want {
			t.Errorf("%s has %q", branch, subjects)
		}
	}
	if len(person.cards) != 0 {
		t.Errorf("an agent asked: %q", person.cards)
	}
}

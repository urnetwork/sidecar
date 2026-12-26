// ur evs name (§11.12's display names): the listing prints each named repo, a change goes to the daemon only once the
// person answers yes at the terminal, and only as a Confirm method. What a name is and who may give one is the root's
// (config_repo_names_test.go).

package main

import (
	"context"
	"maps"
	"os"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon target that keeps the repos' names in memory.
type testUrEvsNameTarget struct {
	testUrDaemonTarget
	names map[sidecar.Id]string
	acts  int
}

func (self *testUrEvsNameTarget) repoNames(network string) (map[sidecar.Id]string, error) {
	return self.names, nil
}

func (self *testUrEvsNameTarget) setRepoName(ctx context.Context, network string, repoId sidecar.Id, name string) error {
	self.acts += 1
	if name == "" {
		delete(self.names, repoId)
	} else {
		self.names[repoId] = name
	}
	return nil
}

func TestEvsNameAsksBeforeItNamesARepo(t *testing.T) {
	notes, photos := sidecar.NewId(), sidecar.NewId()
	target := &testUrEvsNameTarget{names: map[sidecar.Id]string{photos: "photos"}}
	daemon := startTestControlDaemon(t, target, nil)
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	run := func(want int, args ...string) string {
		t.Helper()
		stdout.Reset()
		if code := cli.main(t.Context(), append([]string{"ur", "evs", "name"}, args...)); code != want {
			t.Fatalf("ur evs name %v: exit %d, not %d: %s", args, code, want, stderr.String())
		}
		return stdout.String()
	}
	if said := run(urExitOk); said != photos.String()+"  photos\n" {
		t.Fatalf("the listing: %q", said)
	}
	if said := run(urExitOk, notes.String()); said != notes.String()+" has no name\n" {
		t.Fatalf("a repo without a name: %q", said)
	}
	cli.openTty = func() (urTty, error) { return nil, os.ErrNotExist }
	run(urExitFailed, notes.String(), "field notes")
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"n"}}, nil }
	if said := run(urExitOk, notes.String(), "field notes"); !strings.Contains(said, "nothing changed") || target.acts != 0 {
		t.Fatalf("a refused question: %q, %d changes", said, target.acts)
	}
	run(urExitFailed, notes.String(), "two\nlines")
	run(urExitFailed, notes.String(), " ")
	run(urExitFailed, "notes", "field notes")
	tty := &testTty{lines: []string{"y"}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	run(urExitOk, notes.String(), " field notes ")
	if !maps.Equal(target.names, map[sidecar.Id]string{notes: "field notes", photos: "photos"}) || !strings.Contains(tty.written.String(), "field notes") {
		t.Fatalf("the names %v after asking %q", target.names, tty.written.String())
	}
	cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"y"}}, nil }
	run(urExitOk, photos.String(), "--clear")
	if !maps.Equal(target.names, map[sidecar.Id]string{notes: "field notes"}) || target.acts != 2 {
		t.Fatalf("the names after one was taken back: %v, %d changes", target.names, target.acts)
	}
	for _, method := range urEvsNameMethods(target) {
		if method.Confirm != (method.Name == urMethodEvsName) {
			t.Errorf("%s: confirm %t", method.Name, method.Confirm)
		}
	}
}

//go:build !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

// Which pushed refs a mount's hook takes, over its adds (DESIGN-DETAILS 8.2.1's settings): a ref receive.procReceiveRefs
// leaves out is git's own to move, and a push to it would read as done and never reach evs.

package sidecar

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A mount added again, as each daemon start does, writes nothing of the refs it receives pushes for: a tag pushed
// between two such writes would be git's own to take, and never reach evs. An add that a stop cut short is completed
// by the next.
func TestEvsMountAddNeverLetsGoOfThePushedRefs(t *testing.T) {
	ctx := context.Background()
	system := evsTestGitRunner(t)
	// git, noting what it is run with
	scratch := t.TempDir()
	noted := filepath.Join(scratch, "noted")
	gitPath := filepath.Join(scratch, "git")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + noted + "'\nexec '" + system.Path() + "' \"$@\"\n"
	if err := os.WriteFile(gitPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	git, err := NewEvsGitRunner(ctx, gitPath, t.TempDir(), DefaultEvsSettings(), nil)
	if err != nil {
		t.Fatal(err)
	}
	client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	if _, err := NewEvsMounts(client, t.TempDir(), git); err != nil {
		t.Fatal(err)
	}
	clone := t.TempDir()
	if _, err := git.Run(ctx, "", "init", "--quiet", clone); err != nil {
		t.Fatal(err)
	}
	// what one add writes of the refs, and what they read after it
	add := func() (writes []string, refs string) {
		t.Helper()
		if err := os.WriteFile(noted, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := client.Repo(evsTestId("a mount added again")).Mount(ctx, &EvsMountArgs{Dir: clone, AgentLabel: "agent one"})
		if err != nil {
			t.Fatal(err)
		}
		lines, err := os.ReadFile(noted)
		if err != nil {
			t.Fatal(err)
		}
		for line := range strings.Lines(string(lines)) {
			if strings.Contains(line, "receive.procReceiveRefs") && !strings.Contains(line, "--get-all") {
				writes = append(writes, strings.TrimSpace(line))
			}
		}
		out, err := git.Run(ctx, info.BareDir, "config", "--get-all", "receive.procReceiveRefs")
		if err != nil {
			t.Fatal(err)
		}
		return writes, string(out)
	}
	const both = "refs/heads\nrefs/tags\n"
	if writes, refs := add(); len(writes) == 0 || refs != both {
		t.Fatalf("a new mount wrote %q and takes %q", writes, refs)
	}
	// a daemon that starts adds each mount again, with a push perhaps under way
	if writes, refs := add(); len(writes) != 0 || refs != both {
		t.Errorf("a second add wrote %q and takes %q", writes, refs)
	}
	// an add that a stop ended between the two left one
	info, err := client.Repo(evsTestId("a mount added again")).Mount(ctx, &EvsMountArgs{Dir: clone, AgentLabel: "agent one"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := git.Run(ctx, info.BareDir, "config", "--replace-all", "receive.procReceiveRefs", "refs/heads"); err != nil {
		t.Fatal(err)
	}
	if _, refs := add(); refs != both {
		t.Errorf("an add after a cut one takes %q", refs)
	}
}

// DESIGN-COMPUTE 43.12. The folder an import reads its person's connections in is their own checkout of the repo, as its
// mount names it, and none where the repo has no mount here or its mount has no folder.
func TestEvsMountFolderIsThePersonsOwnCheckout(t *testing.T) {
	git, client := evsTestGitRunner(t), newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
	checkedOutId, bareId := evsTestId("a repo checked out"), evsTestId("a repo mounted alone")
	if folder := evsMountFolder(client, checkedOutId); folder != "" {
		t.Errorf("a client with no mounts names the folder %q", folder)
	}
	if _, err := NewEvsMounts(client, t.TempDir(), git); err != nil {
		t.Fatal(err)
	}
	clone := t.TempDir()
	if _, err := git.Run(t.Context(), "", "init", "--quiet", clone); err != nil {
		t.Fatal(err)
	}
	info, err := client.Repo(checkedOutId).Mount(t.Context(), &EvsMountArgs{Dir: clone, AgentLabel: "agent one"})
	if err != nil || info.Dir == "" {
		t.Fatalf("the mount is %+v, %v", info, err)
	}
	if _, err := client.Repo(bareId).Mount(t.Context(), &EvsMountArgs{}); err != nil {
		t.Fatal(err)
	}
	for repoId, want := range map[Id]string{checkedOutId: info.Dir, bareId: "", evsTestId("a repo with no mount"): ""} {
		if folder := evsMountFolder(client, repoId); folder != want {
			t.Errorf("repo %s has the folder %q, want %q", repoId, folder, want)
		}
	}
}

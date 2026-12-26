//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind && !windows

package sidecar

// ur jj's parallel row (DESIGN-THIRD-PASS.md 52.4), its own folders beside git's, and the tool in git's place.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Runs ur jj in directory as the daemon does.
func jjWorkspaceTestRun(t *testing.T, settings *GitSettings, directory string, args ...string) *GitResult {
	t.Helper()
	fileSystemOf := func(dir string) (GitFileSystem, func() error, error) { return NewGitOsFileSystem(dir, nil) }
	opened, err := openGitWorktree(directory, fileSystemOf)
	if err != nil {
		return &GitResult{Stderr: err.Error(), ExitCode: 128}
	}
	defer opened.close()
	return GitRun(t.Context(), &GitRunArgs{
		FileSystem: opened.GitFileSystem, Dir: directory, Settings: settings, Args: args, Jj: true,
		Committer: &GitCommitter{ClientId: testNetworkId, Name: "agent one"}, Worktrees: gitDaemonWorktrees(opened, directory, fileSystemOf),
	})
}

// Two folders on one repository each have a change of their own. One's work is seen in the other, a change rewritten in
// one meets the files of the other at its next command, and nothing written there is lost.
func TestJjWorkspaces(t *testing.T) {
	settings := DefaultGitSettings()
	main := gitWorktreeTestRepository(t)
	second := filepath.Join(filepath.Dir(main), "second")
	must := func(directory string, args ...string) string {
		t.Helper()
		result := jjWorkspaceTestRun(t, settings, directory, args...)
		if result.ExitCode != 0 {
			t.Fatalf("ur jj %q in %s answered %d: %s%s", args, filepath.Base(directory), result.ExitCode, result.Stdout, result.Stderr)
		}
		return result.Stdout + result.Stderr
	}
	refused := func(directory string, want string, args ...string) {
		t.Helper()
		if result := jjWorkspaceTestRun(t, settings, directory, args...); result.ExitCode == 0 || !strings.Contains(result.Stderr, want) {
			t.Fatalf("ur jj %q answered %d, not a refusal with %q: %s%s", args, result.ExitCode, want, result.Stdout, result.Stderr)
		}
	}
	write := func(directory string, name string, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(directory string, name string) string {
		t.Helper()
		content, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(content)
	}
	write(main, "a.txt", "one\ntwo\nthree\nfour\nfive\n")
	must(main, "commit", "-m", "the base")
	must(main, "workspace", "add", "../second", "-m", "second's")
	refused(main, "already", "workspace", "add", "../second")
	if content := read(second, "a.txt"); content != "one\ntwo\nthree\nfour\nfive\n" {
		t.Fatalf("the second folder starts with %q", content)
	}
	if listed := must(main, "workspace", "list"); !strings.Contains(listed, "default: ") || !strings.Contains(listed, "second: ") || !strings.Contains(listed, "second's") {
		t.Fatalf("the workspaces are\n%s", listed)
	}
	if status := must(second, "status"); !strings.Contains(status, "The working copy has no changes") || !strings.Contains(status, "second's") {
		t.Fatalf("the second folder's status is\n%s", status)
	}
	// work in the second folder, seen in the first
	write(second, "a.txt", "one\ntwo\nthree\nfour\nfive, second\n")
	must(second, "status")
	if shown := must(main, "show", "second@"); !strings.Contains(shown, "+five, second") {
		t.Fatalf("the first folder shows the second's change as\n%s", shown)
	}
	// the change both stand on is written again in the first; what the second wrote meanwhile stays, on top of it
	write(second, "new.txt", "second's own\n")
	must(main, "edit", "@-")
	write(main, "a.txt", "one, base\ntwo\nthree\nfour\nfive\n")
	must(main, "status")
	if content := read(second, "a.txt"); content != "one\ntwo\nthree\nfour\nfive, second\n" {
		t.Fatalf("the first folder's command wrote %q into the second", content)
	}
	must(second, "status")
	if content := read(second, "a.txt"); content != "one, base\ntwo\nthree\nfour\nfive, second\n" {
		t.Fatalf("the second folder holds %q", content)
	}
	if content := read(second, "new.txt"); content != "second's own\n" {
		t.Fatalf("the second folder's new file holds %q", content)
	}
	if listed := must(second, "file", "list"); !strings.Contains(listed, "new.txt") {
		t.Fatalf("the second change holds\n%s", listed)
	}
	gitStock(t, main, "fsck", "--strict", "--no-dangling")
	if status := gitStock(t, second, "status", "--porcelain"); status != " M a.txt\n?? new.txt\n" {
		t.Fatalf("stock git's status in the second folder is %q", status)
	}
	// undo is a workspace's own
	refused(main, "performed in workspace second", "undo")
	must(second, "commit", "-m", "second's, done")
	// a scan of either finds the second's work
	for _, directory := range []string{main, second} {
		result, err := ThreadScanRepository(t.Context(), &ThreadScanArgs{Path: directory})
		if err != nil {
			t.Fatal(err)
		}
		if titles := strings.Join(jjTestTitles(result), "\n"); !strings.Contains(titles, "second's, done") || !strings.Contains(titles, "the base") {
			t.Fatalf("the scan from %s finds\n%s", filepath.Base(directory), titles)
		}
	}
	must(main, "workspace", "forget", "second")
	if listed := must(main, "workspace", "list"); strings.Contains(listed, "second") {
		t.Fatalf("the forgotten workspace is listed:\n%s", listed)
	}
	if shown := must(main, "log", "-r", "all()"); !strings.Contains(shown, "second's, done") {
		t.Fatalf("the forgotten workspace's commit is gone:\n%s", shown)
	}
	// its folder begins anew
	must(second, "status")
}

// Where the person chose jj a run gets it in git's place, and only one of the two; an enclave's agents keep git. Its
// tiers are the commands': one that takes the files in and changes no commit but @ is no write of a branch.
func TestJjToolInGitsPlace(t *testing.T) {
	harness := &Harness{network: newHarnessTestNetwork()}
	specs := map[string]*HarnessToolSpec{HarnessToolGit: harnessToolSpecs[HarnessToolGit], HarnessToolJj: harnessToolSpecs[HarnessToolJj]}
	if registry := newHarnessToolRegistry(harness, specs); registry.frontEnd(HarnessToolGit, HarnessProfileLocal, nil) != HarnessToolGit {
		t.Fatal("a run has jj where nobody chose it")
	}
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	store := instance.Store(&testNetworkId)
	for _, chosen := range []bool{true, true, false, false, true} {
		if err := setGitFrontJj(store, chosen); err != nil {
			t.Fatal(err)
		}
		if held, err := gitFrontJj(store); err != nil || held != chosen {
			t.Fatalf("the choice %v reads %v, %v", chosen, held, err)
		}
	}
	if _, err := gitFrontJj(nil); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatalf("a device without a store: %v", err)
	}
	world := newGitTestToolWorld(t, nil)
	world.git("init")
	world.tool.jj = true
	registry := &HarnessToolRegistry{nameTools: map[string]*harnessRegisteredTool{
		HarnessToolGit: {tool: NewGitTool(harness, nil), spec: specs[HarnessToolGit]}, HarnessToolJj: {tool: world.tool, spec: specs[HarnessToolJj]},
	}}
	for _, row := range []struct {
		profile HarnessProfile
		ceiling []string
		want    string
	}{
		{profile: HarnessProfileLocal, ceiling: nil, want: HarnessToolJj}, {profile: HarnessProfileLocal, ceiling: []string{HarnessToolGit, HarnessToolJj}, want: HarnessToolJj},
		{profile: HarnessProfileLocal, ceiling: []string{HarnessToolGit}, want: HarnessToolGit}, {profile: HarnessProfileEnclave, ceiling: nil, want: HarnessToolGit},
	} {
		if front := registry.frontEnd(HarnessToolGit, row.profile, row.ceiling); front != row.want {
			t.Errorf("%s with %q gets %s", row.profile, row.ceiling, front)
		}
	}
	for args, tier := range map[string]string{
		`{"args":["st"]}`: HarnessToolTierRead, `{"args":["log","-r","@-"]}`: HarnessToolTierRead, `{"args":["op","log"]}`: HarnessToolTierRead,
		`{"args":["describe","-m","x"]}`: HarnessToolTierWrite, `{"args":["git","push"]}`: HarnessToolTierWrite, `{"args":["split"]}`: HarnessToolTierWrite, `{}`: HarnessToolTierWrite,
	} {
		if got := world.tool.RunTier(nil, []byte(args)); got != tier {
			t.Errorf("%s: tier %s, want %s", args, got, tier)
		}
	}
	// through the tool, as an agent calls it
	jj := func(argv ...string) string {
		t.Helper()
		call := NewHarnessCall(&HarnessCallArgs{Run: world.run, AgentName: "agent one", Profile: HarnessProfileLocal, ToolCallId: "c", ToolName: HarnessToolJj, Workspace: world.workspace})
		args, err := json.Marshal(map[string][]string{"args": argv})
		if err != nil {
			t.Fatal(err)
		}
		result, err := harnessRunToolCall(t.Context(), call, specs[HarnessToolJj], world.tool, args, nil)
		if err != nil {
			t.Fatalf("jj %q: %v", argv, err)
		}
		return result.result.Text
	}
	world.write("a.txt", "one\n")
	jj("commit", "-m", "the first")
	if logged := jj("log"); !strings.Contains(logged, "the first") {
		t.Fatalf("jj log answers\n%s", logged)
	}
	if answer := jj("split"); !strings.Contains(answer, "not supported by ur jj; supported: ") {
		t.Fatalf("jj split answers\n%s", answer)
	}
}

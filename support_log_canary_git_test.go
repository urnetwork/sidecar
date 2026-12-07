//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func init() {
	registerSupportLogCanaryDriver("git", testGitDaemonSupportLogCanary)
}

const testGitSupportLogNetwork = "CANARY-git-network"

func testGitSupportLogWorktree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fileSystem, closeFileSystem, err := NewGitOsFileSystem(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFileSystem()
	remote := (&GitRemoteUrl{Network: testGitSupportLogNetwork, RepoId: Id(testSupportLogCanaryIds[0])}).String()
	if _, err := InitGitRepository(t.Context(), &GitInitArgs{FileSystem: fileSystem, Remote: remote}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func testGitSupportLogRun(t *testing.T, run *DaemonMethod, core *Sidecar, dir string, args ...string) *DaemonGitRunResult {
	t.Helper()
	params, err := json.Marshal(&DaemonGitRunParams{Args: args, Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := run.Handler(t.Context(), &DaemonCall{Sidecar: core, Params: params})
	if err != nil {
		t.Fatal(err)
	}
	return reply.(*DaemonGitRunResult)
}

// The command receives the canary in both argv and the remote resolver's error. No EVS client or transport is opened.
func testGitDaemonSupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	dir := testGitSupportLogWorktree(t)
	core := testComputeSidecar()
	core.settings.SupportLog = log
	before, _ := log.Occurrences(SupportLogCodeGitTransferFailed)
	for index, canary := range testSupportLogCanaryStrings {
		resolutions := 0
		run := DaemonGitMethods(&DaemonGitBackends{
			Network: func(call *DaemonCall, name string) (DaemonGitNetwork, error) {
				if name != testGitSupportLogNetwork {
					t.Fatalf("resolved %q instead of the worktree's network", name)
				}
				resolutions++
				if resolutions == 1 {
					return core, nil
				}
				return nil, errors.New(canary)
			},
		})[0]
		command := "fetch"
		if index%2 == 1 {
			command = "push"
		}
		reply := testGitSupportLogRun(t, run, core, dir, command, "origin", canary)
		if reply.ExitCode != 128 || resolutions != 2 || !strings.Contains(reply.Stderr, canary) {
			t.Fatalf("canary %d did not reach the command failure: exit %d, resolutions %d", index, reply.ExitCode, resolutions)
		}
	}
	after, _ := log.Occurrences(SupportLogCodeGitTransferFailed)
	if after-before != len(testSupportLogCanaryStrings) {
		t.Fatalf("the Git canaries wrote %d failures", after-before)
	}
}

func TestGitDaemonSupportLogUsesTheResolvedSidecarRing(t *testing.T) {
	dir := testGitSupportLogWorktree(t)
	clock := newSupportLogTestClock()
	other := openTestSupportLog(t, t.TempDir(), nil, clock)
	resolved := openTestSupportLog(t, t.TempDir(), nil, clock)
	caller := testComputeSidecar()
	caller.settings.SupportLog = other
	remote := testComputeSidecar()
	remote.settings.SupportLog = resolved
	resolutions := 0
	run := DaemonGitMethods(&DaemonGitBackends{
		Network: func(call *DaemonCall, name string) (DaemonGitNetwork, error) {
			if name != testGitSupportLogNetwork {
				t.Fatalf("resolved %q instead of the worktree's network", name)
			}
			resolutions++
			if resolutions == 1 {
				return caller, nil
			}
			return remote, nil
		},
	})[0]
	for _, args := range [][]string{{"fetch", "origin", "main"}, {"push", "origin", "main"}, {"status", "-s"}} {
		resolutions = 0
		if reply := testGitSupportLogRun(t, run, caller, dir, args...); reply.ExitCode != 128 || resolutions != 2 {
			t.Fatalf("offline git %s answered %d after %d resolutions", args[0], reply.ExitCode, resolutions)
		}
	}
	document := testSupportLogBundle(t, resolved, nil).Document
	outcomes := testSupportLogEvents(document, "git.transfer_failed")
	completions := testSupportLogEvents(document, "git.transfer_completed")
	if len(outcomes) != 2 || len(completions) != 0 {
		t.Fatalf("offline commands produced %d failures and %d completions", len(outcomes), len(completions))
	}
	for index, operation := range []string{"fetch", "push"} {
		event := outcomes[index]
		if event.Severity != "degraded" || len(event.Fields) != 2 || event.Fields["git_operation"] != operation ||
			event.Fields["git_failure"] != "other" {
			t.Fatalf("the failed %s event is %+v", operation, event)
		}
	}
	for _, event := range testSupportLogBundle(t, other, nil).Document.Events {
		if event.Component == "git" {
			t.Fatalf("the caller's other ring received %+v", event)
		}
	}
}

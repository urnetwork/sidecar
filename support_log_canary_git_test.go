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
func testGitDaemonFailedResolution(t *testing.T, instance *SidecarInstance, dir, command, canary string) {
	t.Helper()
	resolutions := 0
	run := DaemonGitMethods(&DaemonGitBackends{
		Instance: instance,
		Network: func(call *DaemonCall, name string) (DaemonGitNetwork, error) {
			if name != testGitSupportLogNetwork || call.Sidecar != nil {
				t.Fatalf("resolved %q with a bound Sidecar %t", name, call.Sidecar != nil)
			}
			resolutions++
			return nil, errors.New(canary)
		},
	})[0]
	reply := testGitSupportLogRun(t, run, nil, dir, command, "origin", canary)
	if reply.ExitCode != 128 || resolutions != 2 || !strings.Contains(reply.Stderr, canary) {
		t.Fatalf("%s did not reach the command failure: exit %d, resolutions %d", command, reply.ExitCode, resolutions)
	}
}

func testGitDaemonSupportLogCanary(t *testing.T, log *SupportLog) {
	t.Helper()
	dir := testGitSupportLogWorktree(t)
	instance := &SidecarInstance{supportLog: log}
	before, _ := log.Occurrences(SupportLogCodeGitTransferFailed)
	for index, canary := range testSupportLogCanaryStrings {
		command := "fetch"
		if index%2 == 1 {
			command = "push"
		}
		testGitDaemonFailedResolution(t, instance, dir, command, canary)
	}
	after, _ := log.Occurrences(SupportLogCodeGitTransferFailed)
	if after-before != len(testSupportLogCanaryStrings) {
		t.Fatalf("the Git canaries wrote %d failures", after-before)
	}
}

func TestGitDaemonSupportLogUsesProcessRingWhenResolutionsFail(t *testing.T) {
	log := openTestSupportLog(t, t.TempDir(), nil, newSupportLogTestClock())
	settings := DefaultSidecarSettings()
	settings.SupportLog = log
	instance, err := NewSidecarInstance(t.Context(), &SidecarInstanceArgs{Backend: NewSidecarMemoryBackend(), Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(instance.Close)
	testGitDaemonFailedResolution(t, instance, testGitSupportLogWorktree(t), "fetch", testSupportLogCanaryStrings[1])
	bundle := testSupportLogBundle(t, log, nil)
	outcomes := testSupportLogEvents(bundle.Document, "git.transfer_failed")
	if len(outcomes) != 1 || len(testSupportLogEvents(bundle.Document, "git.transfer_completed")) != 0 {
		t.Fatalf("the unresolved fetch produced %d failure events", len(outcomes))
	}
	if event := outcomes[0]; event.Severity != "degraded" || len(event.Fields) != 2 ||
		event.Fields["git_operation"] != "fetch" || event.Fields["git_failure"] != "other" {
		t.Fatalf("the unresolved fetch event is %+v", event)
	}
	rendered, err := json.Marshal(bundle.Document)
	if err != nil {
		t.Fatal(err)
	}
	if findings := testSupportLogCanaryFindings("the unresolved fetch bundle", rendered); len(findings) != 0 {
		t.Fatalf("the bundle contains canary data: %v", findings)
	}
}

func TestGitDaemonSupportLogUsesTheResolvedSidecarRing(t *testing.T) {
	dir := testGitSupportLogWorktree(t)
	clock := newSupportLogTestClock()
	other := openTestSupportLog(t, t.TempDir(), nil, clock)
	resolved := openTestSupportLog(t, t.TempDir(), nil, clock)
	process := openTestSupportLog(t, t.TempDir(), nil, clock)
	caller := testComputeSidecar()
	caller.settings.SupportLog = other
	remote := testComputeSidecar()
	remote.settings.SupportLog = resolved
	resolutions := 0
	run := DaemonGitMethods(&DaemonGitBackends{
		Instance: &SidecarInstance{supportLog: process},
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
	for _, ring := range []*SupportLog{other, process} {
		for _, event := range testSupportLogBundle(t, ring, nil).Document.Events {
			if event.Component == "git" {
				t.Fatalf("a ring other than the resolved Sidecar's received %+v", event)
			}
		}
	}
}

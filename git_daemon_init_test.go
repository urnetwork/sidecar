//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

package sidecar

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A hosted network where a person makes repositories by their setup.
type testGitInitNetwork struct {
	DaemonGitNetwork
	setup        *GitHostSetup
	underHarness bool
}

func (self *testGitInitNetwork) Identity() *SidecarIdentity {
	return &SidecarIdentity{ClientId: NewId()}
}

func (self *testGitInitNetwork) HarnessAncestor(ctx context.Context, pid int) bool {
	return self.underHarness
}

func (self *testGitInitNetwork) makeGitRepository(ctx context.Context, name string) (*GitRepositoryView, error) {
	return self.setup.MakeRepository(ctx, &GitRepositoryMakeArgs{Confirmed: true, Name: name})
}

// init with a network's address makes a repository named like the folder, in the person's own shell alone: not below an
// agent's harness, not for an agent's call, not for a caller nobody can name, and not over a repository that is there.
func TestUrGitInitMakesARepository(t *testing.T) {
	_, _, world, phone, _ := newTestGitRepositories(t)
	network := &testGitInitNetwork{setup: phone.setup}
	run := DaemonGitMethods(&DaemonGitBackends{Network: func(call *DaemonCall, name string) (DaemonGitNetwork, error) { return network, nil }})[0]
	folder := filepath.Join(t.TempDir(), "field-notes")
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	initialize := func(call *DaemonCall) *DaemonGitRunResult {
		t.Helper()
		params, err := json.Marshal(&DaemonGitRunParams{Args: []string{"init", "ur://network.example"}, Dir: folder})
		if err != nil {
			t.Fatal(err)
		}
		call.Params = params
		reply, err := run.Handler(t.Context(), call)
		if err != nil {
			t.Fatal(err)
		}
		return reply.(*DaemonGitRunResult)
	}
	person := func() *DaemonCall { return &DaemonCall{Hello: &DaemonHello{PeerPid: 4242}} }

	network.underHarness = true
	refused := []*DaemonGitRunResult{initialize(person())}
	network.underHarness = false
	refused = append(refused, initialize(&DaemonCall{Hello: &DaemonHello{}}), initialize(&DaemonCall{Hello: &DaemonHello{PeerPid: 4242}, Agent: &SidecarAgent{Label: "coder"}}),
		initialize(&DaemonCall{Hello: &DaemonHello{PeerPid: 4242, Agent: "coder"}}), initialize(&DaemonCall{Hello: &DaemonHello{PeerPid: 4242, fromContainer: true}}))
	for at, result := range refused {
		if result.ExitCode != 128 || !strings.Contains(result.Stderr, "ur repo create") {
			t.Errorf("caller %d: %d %s", at, result.ExitCode, result.Stderr)
		}
	}
	if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 || len(world.asked) != 0 {
		t.Fatalf("a refused init left %d entries and %d repositories, %v", len(entries), len(world.asked), err)
	}

	if result := initialize(person()); result.ExitCode != 0 || len(world.filed) != 1 {
		t.Fatalf("%d %s, %d made", result.ExitCode, result.Stderr, len(world.filed))
	}
	files, closeFiles, err := NewGitOsFileSystem(folder, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer closeFiles()
	repository, err := OpenGitRepository(t.Context(), &GitOpenArgs{FileSystem: files})
	if err != nil || repository.Remote() != world.address(world.filed[0]) {
		t.Fatalf("the remote is %q, %v", repository.Remote(), err)
	}
	if listed := phone.lists(t); len(listed) != 1 || listed[0].Name != "field-notes" {
		t.Errorf("%+v", listed)
	}

	if again := initialize(person()); again.ExitCode != 128 || !strings.Contains(again.Stderr, "already") || len(world.filed) != 1 {
		t.Errorf("over a repository: %d %s", again.ExitCode, again.Stderr)
	}
	if err := os.RemoveAll(filepath.Join(folder, ".git")); err != nil {
		t.Fatal(err)
	}
	if taken := initialize(person()); taken.ExitCode != 128 || !strings.Contains(taken.Stderr, world.address(world.filed[0])) || len(world.filed) != 1 {
		t.Errorf("the name taken: %d %s", taken.ExitCode, taken.Stderr)
	}
}

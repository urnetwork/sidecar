//go:build !ios_extension && !sidecar_http && !js && !android && !ios && !sdk_mobile_bind && !windows

package sidecar

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A daemon's first run removes the copies the daemon before it left in the container, and never its own or anything
// else that lies there. They once stayed for as long as the container did, each a whole clone (DUE-21).
func TestHarnessRemovesTheCopiesAnEarlierDaemonLeft(t *testing.T) {
	attempt, idle, later := "/tmp/ur-attempt-"+strings.Repeat("1", 32), "/tmp/ur-idle-"+strings.Repeat("2", 32), "/tmp/ur-later-"+strings.Repeat("3", 32)
	container := &testDeadlineCheckout{tree: strings.Repeat("c", 40)}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		AgentToolWorkPlan: harnessToolSpecs[AgentToolWorkPlan],
		harnessToolBash:   harnessToolSpecs[harnessToolBash],
	}, &HarnessArgs{Container: container})
	agent := world.agent(t, nil).(*harnessAgent)
	agent.enclaveDir = harnessAttemptSource
	// another agent of this daemon has a copy open already
	open := agent.harness.copies.add(harnessCopyLater, NewId())
	container.left = []string{attempt, open, idle, later, "/tmp/ur-later-mine; echo injected", "/tmp/ur-other-" + strings.Repeat("4", 32), "/workspace"}
	removals := func() []string {
		return slices.DeleteFunc(slices.Clone(container.commands), func(command string) bool { return !strings.Contains(command, "\nrm -rf -- /tmp/ur-") })
	}
	if err := agent.freezeCheckout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if removed := removals(); len(removed) != 1 || !strings.HasSuffix(removed[0], "\nrm -rf -- "+attempt+" "+idle+" "+later) {
		t.Fatalf("removed %q", removed)
	}
	// once is enough: what lies there now is this daemon's
	if err := agent.freezeCheckout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if removed := removals(); len(removed) != 1 {
		t.Fatalf("the second prompt removed %q", removed[1:])
	}
}

// The listing names each copy's folder, not a link or a file of such a name, and nothing where there is none.
func TestHarnessListsTheCopiesInAContainer(t *testing.T) {
	root := t.TempDir()
	list := func() []string {
		t.Helper()
		output, err := exec.CommandContext(t.Context(), "bash", "-c", "set -euo pipefail\n"+strings.ReplaceAll(harnessCopyList, "/tmp/", root+"/")).Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Fields(string(output))
	}
	if listed := list(); len(listed) != 0 {
		t.Fatalf("an empty folder lists %q", listed)
	}
	want := []string{}
	for _, name := range []string{"ur-attempt-1", "ur-idle-2", "ur-later-3"} {
		want = append(want, filepath.Join(root, name))
		if err := os.Mkdir(want[len(want)-1], 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "ur-later-file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(want[0], filepath.Join(root, "ur-later-link")); err != nil {
		t.Fatal(err)
	}
	if listed := list(); !slices.Equal(listed, want) {
		t.Fatalf("listed %q, want %q", listed, want)
	}
}

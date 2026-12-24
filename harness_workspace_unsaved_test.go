//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"testing"
)

// The app is killed twice while its session has files that no commit has: one changed in a repository, and one outside
// of any. The session comes back to both as the agent left them, in the same folder.
func TestHarnessUnsavedFilesOutliveTheApp(t *testing.T) {
	starts := newTestHarnessStarts(t)
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), starts.args())
	starts.first(device.world)
	events := device.prompt("Change the read me, and note the plan.",
		testHarnessGitCall(t, "clone", "clone", device.remote(), "work"),
		[3]string{"readme", "read", `{"path":"work/README.md"}`},
		[3]string{"change", "write", `{"path":"work/README.md","content":"Changed, in no commit.\n"}`},
		[3]string{"plan", "write", `{"path":"notes/plan.txt","content":"In no repository.\n"}`})
	device.answered(events, "clone", "Cloning into 'work'...")
	folder := starts.registered()[device.agent.Run().Id()]
	if !harnessWorkspaceFolderName(folder) || !starts.stands(folder) {
		t.Fatalf("the open run names %q", folder)
	}

	harness := device.world.harness
	for start := 1; start <= 2; start++ {
		starts.kill(harness)
		next, reopened, err := starts.next()
		if err != nil || len(reopened) != 1 || reopened[0].Id() != device.agent.Id() {
			t.Fatalf("start %d reopened %d: %v", start, len(reopened), err)
		}
		harness, device.agent, device.log = next, reopened[0], harnessCollect(t, reopened[0])
		if name := starts.registered()[device.agent.Run().Id()]; name != folder {
			t.Errorf("start %d: the run names %q after it came back to %q", start, name, folder)
		}
	}
	events = device.prompt("What did you leave?",
		[3]string{"readme again", "read", `{"path":"work/README.md"}`},
		[3]string{"plan again", "read", `{"path":"notes/plan.txt"}`},
		testHarnessGitCall(t, "status", "-C", "work", "status", "--short"))
	device.answered(events, "readme again", "Changed, in no commit.")
	device.answered(events, "plan again", "In no repository.")
	device.answered(events, "status", "M README.md")
}

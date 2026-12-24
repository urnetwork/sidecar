//go:build !ios_extension && !sidecar_http && !js

// A Harness on a scripted model works on a ur:// repository with the bundled git alone (DESIGN-COMPUTE §13.4, §13.6):
// its model's git calls clone it, commit and push, against the in-memory evs. No process, listener or network is used,
// so the same tests run where an app does, Android's kernel and files included. The app itself, its host interface
// and a real server are not in them.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

const testHarnessGitNetwork = "network.example"

// One device: its evs client on the shared repository, and a Harness whose git reaches it.
type testHarnessGitDevice struct {
	t      *testing.T
	writer *evsTestWriter
	world  *harnessTestWorld
	agent  HarnessAgent
	log    *harnessEventLog
}

// The repository of every device here, holding one commit another device pushed.
func newTestHarnessGitRepository(t *testing.T) *evsTestWriter {
	t.Helper()
	writer := newEvsTestWriter(t)
	writer.world.mode = protocol.EvsRefMode_EVS_REF_GIT
	writer.server.know("README.md", "note.txt")
	if _, err := writer.repo.WriteAtTip(t.Context(), &EvsWriteAtTipArgs{
		Path: "README.md", Content: strings.NewReader("Read me first.\n"), AgentLabel: "earlier",
	}); err != nil {
		t.Fatal(err)
	}
	return writer
}

// A Harness with the git tool and the file tools it ships with, and one agent. The tool is the registered one but for
// its way to evs, which a Sidecar's network gives it. Args, nil for none, are the Harness's others.
func newTestHarnessGitDevice(t *testing.T, writer *evsTestWriter, args *HarnessArgs) *testHarnessGitDevice {
	t.Helper()
	git := *harnessToolSpecs[HarnessToolGit]
	git.New = func(harness *Harness) (HarnessTool, error) {
		tool := NewGitTool(harness, nil)
		tool.evsOf = func(ctx context.Context, call *HarnessCall, remote *GitRemoteUrl) (*EvsClient, error) {
			if remote.Network != testHarnessGitNetwork || remote.RepoId != writer.world.repoId {
				return nil, errGitToolRepoUnlisted
			}
			return writer.test.client, nil
		}
		tool.clientOf = func() *Id {
			clientId := writer.test.client.args.Identity().ClientId
			return &clientId
		}
		return tool, nil
	}
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		HarnessToolGit: &git, "read": harnessToolSpecs["read"], "write": harnessToolSpecs["write"],
	}, args)
	agent := world.agent(t, &HarnessAgentSpec{Name: "coder"})
	return &testHarnessGitDevice{t: t, writer: writer, world: world, agent: agent, log: harnessCollect(t, agent)}
}

// One scripted call of the git tool.
func testHarnessGitCall(t *testing.T, id string, argv ...string) [3]string {
	t.Helper()
	args, err := json.Marshal(map[string][]string{"args": argv})
	if err != nil {
		t.Fatal(err)
	}
	return [3]string{id, HarnessToolGit, string(args)}
}

// The repository's address.
func (self *testHarnessGitDevice) remote() string {
	return "ur://" + testHarnessGitNetwork + "/id:" + self.writer.world.repoId.String()
}

// Prompts the agent, whose model makes calls one after another and then answers, and gives the turn's events.
func (self *testHarnessGitDevice) prompt(text string, calls ...[3]string) []*HarnessEvent {
	self.t.Helper()
	for _, call := range calls {
		self.world.router.script(harnessToolsCall(call))
	}
	self.world.router.script(harnessTextCall("Done."))
	harnessPromptIdle(self.t, self.agent, text)
	return self.log.until(self.t, HarnessEventAgentSettled)
}

// The answer of one call holds want.
func (self *testHarnessGitDevice) answered(events []*HarnessEvent, callId string, want string) {
	self.t.Helper()
	text := harnessToolResultOf(self.t, events, callId).Text()
	if !strings.Contains(text, want) || strings.Contains(text, "exit status") {
		self.t.Fatalf("%s answered %q, want %q", callId, text, want)
	}
}

// Clones the repository, writes note.txt and commits it. Nothing is pushed.
func (self *testHarnessGitDevice) commitNote(content string, message string) {
	self.t.Helper()
	write, err := json.Marshal(map[string]string{"path": "work/note.txt", "content": content})
	if err != nil {
		self.t.Fatal(err)
	}
	events := self.prompt("Add a note to the repository.",
		testHarnessGitCall(self.t, "clone", "clone", self.remote(), "work"),
		[3]string{"readme", "read", `{"path":"work/README.md"}`},
		[3]string{"write", "write", string(write)},
		testHarnessGitCall(self.t, "add", "-C", "work", "add", "-A"),
		testHarnessGitCall(self.t, "commit", "-C", "work", "commit", "-m", message))
	self.answered(events, "clone", "Cloning into 'work'...")
	self.answered(events, "readme", "Read me first.")
	self.answered(events, "commit", message)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded {
		self.t.Fatalf("the turn stopped as %q", reason)
	}
}

// Another device's Harness, which shares nothing with the first but evs, clones and finds the note and its one commit
// on top of the earlier one.
func (self *testHarnessGitDevice) clonedElsewhere(content string, message string) {
	self.t.Helper()
	other := newTestHarnessGitDevice(self.t, self.writer.otherDevice(self.t, "second device"), nil)
	events := other.prompt("What does the note say?",
		testHarnessGitCall(self.t, "clone", "clone", other.remote(), "copy"),
		[3]string{"note", "read", `{"path":"copy/note.txt"}`},
		testHarnessGitCall(self.t, "log", "-C", "copy", "log", "--format=%s"),
		testHarnessGitCall(self.t, "status", "-C", "copy", "status", "-sb"))
	other.answered(events, "note", content)
	log := harnessToolResultOf(self.t, events, "log").Text()
	if subjects := strings.Split(strings.TrimSpace(log), "\n"); len(subjects) != 2 || subjects[0] != message {
		self.t.Fatalf("the second clone's log: %q", log)
	}
	if status := harnessToolResultOf(self.t, events, "status").Text(); status != "## main...origin/main\n" {
		self.t.Fatalf("the second clone's status: %q", status)
	}
}

// The first device's model clones, commits and pushes, and a second device's clone has the commit.
func TestHarnessModelClonesCommitsAndPushes(t *testing.T) {
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), nil)
	device.commitNote("Written by the agent.\n", "Add the note")
	events := device.prompt("Push it.", testHarnessGitCall(t, "push", "-C", "work", "push"))
	device.answered(events, "push", "  main -> main\n")
	if version, _ := device.writer.world.head(); version != 2 {
		t.Fatalf("the ref stands at version %d after one push", version)
	}
	device.clonedElsewhere("Written by the agent.\n", "Add the note")
}

// Cuts one push's connection while its request is out, as the person's Stop does: before evs has it, or once evs has
// committed it and only the answer is lost.
type testHarnessPushCut struct {
	next      http.RoundTripper
	stop      func()
	committed bool
	once      sync.Once
}

func (self *testHarnessPushCut) RoundTrip(request *http.Request) (*http.Response, error) {
	cut := false
	if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/push") {
		self.once.Do(func() { cut = true })
	}
	if !cut {
		return self.next.RoundTrip(request)
	}
	if self.committed {
		response, err := self.next.RoundTrip(request)
		if err != nil {
			return nil, err
		}
		response.Body.Close()
	}
	self.stop()
	guard := time.NewTimer(30 * time.Second)
	defer guard.Stop()
	select {
	case <-request.Context().Done():
		return nil, request.Context().Err()
	case <-guard.C:
		return nil, errors.New("the stopped run left its push's request open")
	}
}

// Stops the run in the middle of its push, continues it with the same push, and holds that evs has the commit once.
func testHarnessPushStoppedAndContinued(t *testing.T, committed bool) {
	device := newTestHarnessGitDevice(t, newTestHarnessGitRepository(t), nil)
	device.commitNote("Kept over a stop.\n", "Add the note")

	client := device.writer.test.client
	client.args.Transport = &testHarnessPushCut{next: client.args.Transport, stop: device.agent.Abort, committed: committed}
	client.http.transport = wrapSidecarApiTransport(client.args.Transport)
	device.world.router.script(harnessToolsCall(testHarnessGitCall(t, "stopped", "-C", "work", "push")))
	harnessPromptIdle(t, device.agent, "Push it.")
	events := device.log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopAborted {
		t.Fatalf("the stopped turn ended as %q", reason)
	}
	want, answer := uint64(1), "  main -> main\n"
	if committed {
		want, answer = 2, "Everything up-to-date\n"
	}
	if version, _ := device.writer.world.head(); version != want {
		t.Fatalf("the ref stands at version %d after the stop, want %d", version, want)
	}

	events = device.prompt("Go on.",
		testHarnessGitCall(t, "again", "-C", "work", "push"),
		testHarnessGitCall(t, "status", "-C", "work", "status"))
	device.answered(events, "again", answer)
	if status := harnessToolResultOf(t, events, "status").Text(); strings.Contains(status, "is pending") || !strings.Contains(status, "nothing to commit") {
		t.Fatalf("status after the second push: %q", status)
	}
	if version, _ := device.writer.world.head(); version != 2 {
		t.Fatalf("the ref stands at version %d after the push went on", version)
	}
	device.clonedElsewhere("Kept over a stop.\n", "Add the note")
}

func TestHarnessPushStoppedBeforeItArrivedGoesOn(t *testing.T) {
	testHarnessPushStoppedAndContinued(t, false)
}

func TestHarnessPushStoppedAfterItCommittedGoesOn(t *testing.T) {
	testHarnessPushStoppedAndContinued(t, true)
}
